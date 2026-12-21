"""The artifact contract and shared helpers for publication hosts.

The host programs write artifacts under an output directory. This module owns the names,
JSON shapes, atomic writes and content-addressed paths of those artifacts. It has no HTTP
client, no publisher key code and no image processing.
"""

from __future__ import annotations

import base64
import hashlib
import itertools
import json
import math
import os
import queue
import re
import selectors
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, ValidationError

from .errors import GloveboxError
from .transport import (
    MAX_REPLY_BYTES,
    READ_CHUNK_BYTES,
    NoReply,
    RpcError,
    process_environment,
    reply_result,
)

# The time limit of one call to a process of a host program, in seconds, if the caller
# gives none. `feed.verify` reads a whole federation feed, so the limit is long; it is
# there so that a process that gives no reply does not stop the host program for ever.
CALL_TIMEOUT_SECONDS = 300.0

# The rules version of the verify key: that of `canonical_verify_key` of the executable.
# Version 3: a descriptor of a bundle keeps the namespace declarations that it uses.
RULES_VERSION = 3
# What a host does for an entity that feed.verify skipped for a fault (`on_skipped` of a
# source): publish its signed descriptor of the previous release again, or not publish it.
SKIPPED_POLICIES = ("fallback", "drop")
# The skip reasons that are no fault of a descriptor: the entity has no role for the
# publication. The policy of the source does not apply to them.
SKIPPED_OUT_OF_SCOPE = frozenset({"no_role"})
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
LOGO_PATH_RE = re.compile(r"^[0-9a-f]{64}\.png$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class HostError(GloveboxError):
    """An error of the host program."""


class PublishError(HostError):
    """An error reply from a saml-glovebox process."""

    def __init__(self, code: Any, message: str, data: Any) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.data = data


class Closed(BaseModel):
    """A closed JSON object."""

    model_config = ConfigDict(extra="forbid")


class PublishedLogo(Closed):
    path: str
    text: str


class PublicationInfo(Closed):
    publisher: str
    creation_instant: Optional[str] = None
    publication_id: Optional[str] = None


class TrustRecord(Closed):
    mode: Literal["signature", "configured"]
    certificate_sha256: list[str]
    require_valid_until: bool


class VerifiedFile(Closed):
    version: int
    url: str
    body_sha256: str
    trust: TrustRecord
    feed_valid_until: Optional[str] = None
    publication: Optional[PublicationInfo] = None
    skipped: dict[str, int]
    skipped_sha256: str
    descriptors: int
    descriptors_sha256: str


class DescriptorLine(Closed):
    entity_id: str
    sha256: str
    valid_until: Optional[str] = None
    roles: list[str]
    logos: list[PublishedLogo]


class SkippedLine(Closed):
    """One line of skipped.jsonl: a descriptor of the feed that is not in the bundle."""

    entity_id: Optional[str] = None
    reason: str
    message: str


class SignatureSidecar(Closed):
    signed_sha256: str
    valid_until: str
    certificate_sha256: str
    certificate_not_after: str
    removed_publication: Optional[PublicationInfo] = None
    facts: dict[str, Any]
    logos: list[PublishedLogo]


class ManifestSource(Closed):
    url: str
    body_sha256: str
    confirmed_at: str
    newest: bool
    feed_valid_until: Optional[str] = None
    publication: Optional[PublicationInfo] = None
    out: str


class ManifestLogos(Closed):
    base_url: str
    count: int


class Manifest(Closed):
    channel: str
    manifest_id: str
    published_at: str
    digest: str
    valid_until: str
    signing_inputs: dict[str, Any]
    sources: list[ManifestSource]
    entities: int
    skipped: dict[str, int]
    signatures: list[str]
    logos: Optional[ManifestLogos] = None
    # The entities with the signed descriptor of the previous release, not a new one:
    # feed.verify skipped their descriptor of the feed (the policy `fallback`).
    # `valid_until` of the manifest does not count them: each has its own in entities.jsonl.
    carried: list[str] = []


class ChannelIndexEntry(Closed):
    manifest: str
    manifest_id: str
    published_at: Optional[str]
    valid_until: Optional[str]
    digest: Optional[str]
    entities: int
    logos: Optional[ManifestLogos]


class ChannelsIndex(Closed):
    version: int
    updated_at: str
    channels: dict[str, ChannelIndexEntry]


class LogoIndexEntry(Closed):
    png_sha256: Optional[str]
    source_sha256: Optional[str]
    failed: bool


class LogosIndex(Closed):
    version: int
    updated_at: str
    path: str
    files: dict[str, LogoIndexEntry]


@dataclass
class Source:
    url: str
    trust: str
    certificates: list[str]
    require_valid_until: bool
    max_validity_seconds: int
    max_stale_seconds: int
    priority: float = 0.0
    omit: list[str] = field(default_factory=list)
    # One of SKIPPED_POLICIES: what the host does for an entity that feed.verify skipped.
    on_skipped: str = "fallback"


@dataclass
class Channel:
    name: str
    sources: list[Source]
    assets_base_url: str | None = None


@dataclass
class ChannelConfig:
    path: Path
    channels: list[Channel]

    def sources(self) -> list[Source]:
        found: list[Source] = []
        keys: dict[str, str] = {}
        for channel in self.channels:
            for source in channel.sources:
                key = source_trust_key(source)
                known = keys.get(source.url)
                if known is None:
                    keys[source.url] = key
                    found.append(source)
                elif known != key:
                    raise HostError(
                        f"the source has different trust settings in two channels: {source.url}"
                    )
        return found

    def channel(self, name: str) -> Channel:
        for channel in self.channels:
            if channel.name == name:
                return channel
        raise HostError(f"the channel is not in the config: {name}")


def utc_text(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime(TIME_FORMAT)


def parse_utc(text: str) -> datetime:
    try:
        return datetime.strptime(text, TIME_FORMAT).replace(tzinfo=timezone.utc)
    except ValueError as error:
        raise HostError(f"not a UTC time: {text}") from error


def now_utc() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def canonical_json(value: Any) -> bytes:
    # The executable writes a character that is not ASCII as UTF-8, and not as \uXXXX.
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()


def sha1_hex(text: str) -> str:
    return hashlib.sha1(text.encode()).hexdigest()


def certificate_sha256_pem(text: str) -> str:
    body = "".join(
        line for line in text.splitlines() if line and not line.startswith("-----")
    )
    try:
        der = base64.b64decode(body, validate=True)
    except ValueError as error:
        raise HostError("the certificate is not valid PEM") from error
    return sha256_hex(der)


def source_trust_key(source: Source) -> str:
    value = {
        "trust": source.trust,
        "certificates": source.certificates,
        "require_valid_until": source.require_valid_until,
        "max_validity_seconds": source.max_validity_seconds,
        "max_stale_seconds": source.max_stale_seconds,
    }
    return sha256_hex(canonical_json(value))


def trust_record(source: Source) -> dict[str, Any]:
    hashes = (
        sorted(certificate_sha256_pem(text) for text in source.certificates)
        if source.trust == "signature"
        else []
    )
    return {
        "mode": source.trust,
        "certificate_sha256": hashes,
        "require_valid_until": source.require_valid_until,
    }


def verify_key_for(source: Source) -> str:
    document = {
        "rules_version": RULES_VERSION,
        "url": source.url,
        "trust": trust_record(source),
    }
    return sha256_hex(canonical_json(document))


def feed_bundle(body_sha256: str, verify_key: str) -> str:
    return f"feeds/{body_sha256}/{verify_key}"


def signature_bundle(descriptor_sha256: str, sign_inputs_key: str) -> str:
    return f"signatures/{descriptor_sha256}/{sign_inputs_key}"


def logo_source(logo_path: str) -> str:
    return f"logos/{logo_path}.source"


def atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    try:
        with os.fdopen(handle, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def json_bytes(value: Any) -> bytes:
    if isinstance(value, BaseModel):
        value = value.model_dump(mode="json")
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def write_json(path: Path, value: Any) -> None:
    atomic_write_bytes(path, json_bytes(value))


def read_json(path: Path) -> dict[str, Any] | None:
    try:
        value = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def write_jsonl(path: Path, lines: list[Any]) -> None:
    data = []
    for line in lines:
        if isinstance(line, BaseModel):
            line = line.model_dump(mode="json")
        data.append(json.dumps(line, separators=(",", ":")))
    atomic_write_bytes(path, ("".join(item + "\n" for item in data)).encode())


def read_jsonl(path: Path) -> list[Any]:
    try:
        lines = path.read_text().splitlines()
    except OSError as error:
        raise HostError(f"cannot read JSON lines: {path}") from error
    values = []
    for line in lines:
        if not line.strip():
            continue
        try:
            values.append(json.loads(line))
        except ValueError as error:
            raise HostError(f"a line is not JSON: {path}") from error
    return values


def parse_logos_jsonl(path: Path) -> list[tuple[str, str]]:
    logos: list[tuple[str, str]] = []
    for value in read_jsonl(path):
        if (
            not isinstance(value, list)
            or len(value) != 2
            or not all(isinstance(item, str) for item in value)
            or not LOGO_PATH_RE.match(value[0])
            or not value[1]
        ):
            raise HostError(f"a logos.jsonl line is not [path, source]: {path}")
        logos.append((value[0], value[1]))
    return logos


def write_logos_jsonl(path: Path, logos: dict[str, str]) -> None:
    write_jsonl(path, [[name, logos[name]] for name in sorted(logos)])


def certificate_pem(entry: Any, base: Path) -> str:
    if isinstance(entry, str):
        path = Path(entry)
        if not path.is_absolute():
            path = base / path
        try:
            return path.read_text()
        except OSError as error:
            raise HostError(f"a certificate cannot be read: {path}") from error
    if isinstance(entry, dict):
        if "cert_pem" in entry:
            return str(entry["cert_pem"])
        if "cert_file" in entry:
            path = Path(str(entry["cert_file"]))
            if not path.is_absolute():
                path = base / path
            try:
                return path.read_text()
            except OSError as error:
                raise HostError(f"a certificate cannot be read: {path}") from error
    raise HostError("a certificate is not a path or a table with cert_file or cert_pem")


def require_int(value: Any, name: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise HostError(f"{name} is not an integer")
    if value < low or value > high:
        raise HostError(f"{name} is not from {low} to {high}: {value}")
    return value


def parse_source(table: dict[str, Any], base: Path) -> Source:
    url = table.get("url")
    if not isinstance(url, str) or not url:
        raise HostError("a source has no url")
    trust = table.get("trust")
    certificates_raw = table.get("certificates", [])
    if not isinstance(certificates_raw, list):
        raise HostError(f"certificates of {url} are not an array")
    certificates = [certificate_pem(item, base) for item in certificates_raw]
    if trust is None:
        trust = "signature" if certificates else ""
    if trust not in ("signature", "configured"):
        raise HostError(f"the source has no correct trust decision: {url}")
    if trust == "signature" and not certificates:
        raise HostError(f"trust signature needs a certificate: {url}")
    if trust == "configured" and certificates:
        raise HostError(f"trust configured refuses certificates: {url}")
    require = table.get("require_valid_until")
    if require is None:
        require = trust == "signature"
    if not isinstance(require, bool):
        raise HostError(f"require_valid_until is not a boolean: {url}")
    max_validity = require_int(
        table.get("max_validity_seconds", 28 * 86400),
        f"max_validity_seconds of {url}",
        3600,
        366 * 86400,
    )
    max_stale = require_int(
        table.get("max_stale_seconds", 7 * 86400),
        f"max_stale_seconds of {url}",
        3600,
        366 * 86400,
    )
    priority = table.get("priority", 0)
    if isinstance(priority, bool) or not isinstance(priority, (int, float)):
        raise HostError(f"priority of {url} is not a number")
    omit_raw = table.get("omit", [])
    if not isinstance(omit_raw, list):
        raise HostError(f"omit of {url} is not an array")
    omit: list[str] = []
    for item in omit_raw:
        if isinstance(item, str):
            omit.append(item)
        elif isinstance(item, dict) and isinstance(item.get("entity_id"), str):
            omit.append(item["entity_id"])
        else:
            raise HostError(f"an omit entry of {url} has no entity ID")
    on_skipped = table.get("on_skipped", "fallback")
    if on_skipped not in SKIPPED_POLICIES:
        raise HostError(
            f"on_skipped of {url} is not one of: {', '.join(SKIPPED_POLICIES)}"
        )
    return Source(
        url=url,
        trust=trust,
        certificates=certificates,
        require_valid_until=require,
        max_validity_seconds=max_validity,
        max_stale_seconds=max_stale,
        priority=float(priority),
        omit=omit,
        on_skipped=on_skipped,
    )


def load_channels(path: Path) -> ChannelConfig:
    path = path.resolve()
    try:
        raw = tomllib.loads(path.read_text())
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise HostError(f"the channel file cannot be read: {path}") from error
    channels: list[Channel] = []
    names: set[str] = set()
    for name, value in raw.items():
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", name):
            raise HostError(f"the channel name is not permitted: {name}")
        if name in names:
            raise HostError(f"the channel is given two times: {name}")
        names.add(name)
        if not isinstance(value, dict):
            raise HostError(f"the channel is not a table: {name}")
        source_raw = value.get("sources")
        if not isinstance(source_raw, list) or not source_raw:
            raise HostError(f"the channel has no source: {name}")
        sources = []
        for item in source_raw:
            if not isinstance(item, dict):
                raise HostError(f"a source of {name} is not a table")
            parsed = parse_source(item, path.parent)
            parsed.omit = list(dict.fromkeys(parsed.omit))
            sources.append(parsed)
        base_url = value.get("assets_base_url")
        if base_url is not None and (
            not isinstance(base_url, str)
            or len(base_url.encode()) > 1024
            or not re.fullmatch(r"https?://[^/?#\s][^?#\s]*/", base_url)
        ):
            raise HostError(f"assets_base_url of {name} is not permitted: {base_url}")
        channels.append(Channel(name=name, sources=sources, assets_base_url=base_url))
    if not channels:
        raise HostError("the channel file has no channel")
    config = ChannelConfig(path=path, channels=channels)
    config.sources()
    return config


def channel_names(path: Path) -> list[str]:
    path = path.resolve()
    try:
        raw = tomllib.loads(path.read_text())
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise HostError(f"the channel file cannot be read: {path}") from error
    names = []
    for name in raw:
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", name):
            raise HostError(f"the channel name is not permitted: {name}")
        names.append(name)
    if not names:
        raise HostError("the channel file has no channel")
    return names


def public_host(hostname: str) -> list[str]:
    """The addresses of a host name, each one a public address.

    Raises `HostError` if the name does not resolve, or if one address is not public: a
    name with a private address must not make the host program call an internal service.
    The caller must connect to one of the returned addresses, and not resolve the name a
    second time: a second answer of the DNS can be a different address.
    """
    import ipaddress

    try:
        found = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except socket.gaierror as error:
        raise HostError(f"the host cannot be resolved: {hostname}") from error
    addresses: list[str] = []
    for family, _, _, _, sockaddr in found:
        address = ipaddress.ip_address(sockaddr[0])
        if family == socket.AF_INET6:
            address = address.ipv4_mapped or address
        if not address.is_global:
            raise HostError(f"the host has a non-public address: {hostname}")
        if str(sockaddr[0]) not in addresses:
            addresses.append(str(sockaddr[0]))
    if not addresses:
        raise HostError(f"the host cannot be resolved: {hostname}")
    return addresses


@dataclass(frozen=True)
class PinnedRequest:
    """One HTTP request to the checked address of a host, for `httpx`.

    `url` has the address in the place of the host name, so the HTTP client resolves no
    name. `headers` has the `Host` of the name. `extensions` names the host for TLS: the
    certificate must be the one of the name, not of the address.
    """

    url: str
    headers: dict[str, str]
    extensions: dict[str, str]


def pinned_request(url: str) -> PinnedRequest:
    """Resolves the host of an http or https URL one time and checks each address.

    The host program gives `url`, `headers` and `extensions` of the result to the HTTP
    client. It calls this for each request and for each redirect.
    """
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise HostError(f"the URL is not http or https: {url}")
    if parsed.username is not None or parsed.password is not None:
        raise HostError(f"the URL has a user or a password: {url}")
    try:
        port = parsed.port
    except ValueError as error:
        raise HostError(f"the URL has no valid port: {url}") from error
    hostname = parsed.hostname
    address = public_host(hostname)[0]
    host = f"[{hostname}]" if ":" in hostname else hostname
    target = f"[{address}]" if ":" in address else address
    if port is not None:
        host = f"{host}:{port}"
        target = f"{target}:{port}"
    return PinnedRequest(
        url=urllib.parse.urlunsplit(
            (parsed.scheme, target, parsed.path, parsed.query, "")
        ),
        headers={"Host": host},
        extensions={"sni_hostname": hostname} if parsed.scheme == "https" else {},
    )


def log_event(event: str, level: str = "info", **fields: Any) -> None:
    """Write one JSON log line to stderr."""
    record = {"level": level, "event": event, **fields}
    print(json.dumps(record, sort_keys=True), file=sys.stderr)


class RpcClient:
    """One long-running saml-glovebox JSON-RPC process, with the limits of a call.

    The process stays for many calls: it reads its key or its feed certificates one time.
    Each call has the checks of `ProcessTransport`: a time limit, the byte limit
    `MAX_REPLY_BYTES` of the reply, and a reply that is JSON-RPC 2.0 with the `id` of the
    request. A process that is late, that writes too much, that writes a reply that is
    not for the request, or that writes more than one line, is killed with its process
    group. The call that failed is never sent again. The next call starts a new process.

    `timeout` is the time limit of a call in seconds, if the call gives none. `env` is
    the whole environment of the process. The default is that of `ProcessTransport`: only
    the variables of `saml_glovebox.transport.PASSED_VARIABLES`.
    """

    def __init__(
        self,
        command: list[str],
        env: Mapping[str, str] | None = None,
        timeout: float = CALL_TIMEOUT_SECONDS,
    ) -> None:
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError(f"the time limit is not a positive number: {timeout}")
        self.command = command
        self.env = dict(env) if env is not None else None
        self.timeout = timeout
        self.lock = threading.Lock()
        self.ids = itertools.count(1)
        self.starts = 0
        self.closed = False
        self.process: subprocess.Popen[bytes] | None = None
        with self.lock:
            self._start()

    def _start(self) -> None:
        try:
            self.process = subprocess.Popen(
                self.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=None,
                env=process_environment(self.env),
                start_new_session=True,
            )
        except OSError as error:
            self.process = None
            raise HostError(f"the glovebox process does not start: {error}") from error
        self.starts += 1
        if self.starts > 1:
            log_event("glovebox_restarted", pid=self.process.pid, starts=self.starts)

    def _stop(self) -> None:
        """Kills the process group of the process and releases its pipes."""
        process = self.process
        self.process = None
        if process is None:
            return
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass
        for stream in (process.stdin, process.stdout):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass

    def _between_calls(self) -> str | None:
        """What stdout of the process has before a request: None for nothing, as a
        correct process that waits, or the cause for which it cannot take the request.
        """
        process = self.process
        if process is None or process.stdout is None:
            return None
        stdout = process.stdout.fileno()
        os.set_blocking(stdout, False)
        try:
            data = os.read(stdout, 1)
        except BlockingIOError:
            return None
        except OSError as error:
            return f"its output cannot be read: {error}"
        if not data:
            # For example the setting process.max_requests of the process.
            return "it stopped after the call before"
        return "bytes after the reply of the call before"

    def _failed(self, method: str, cause: str) -> HostError:
        """Stops the process after a failure of a call, and gives the error to raise."""
        process = self.process
        pid = process.pid if process is not None else None
        self._stop()
        log_event(
            "glovebox_stopped", level="error", method=method, pid=pid, cause=cause
        )
        return HostError(f"the glovebox process failed in {method}: {cause}")

    def _exchange(self, method: str, line: bytes, timeout: float) -> bytes:
        """Writes the request line and returns the reply line, without its line feed."""
        process = self.process
        if process is None or process.stdin is None or process.stdout is None:
            raise HostError("the glovebox process is closed")
        deadline = time.monotonic() + timeout
        stdin = process.stdin.fileno()
        stdout = process.stdout.fileno()
        os.set_blocking(stdin, False)
        os.set_blocking(stdout, False)
        selector = selectors.DefaultSelector()
        selector.register(stdin, selectors.EVENT_WRITE, "stdin")
        selector.register(stdout, selectors.EVENT_READ, "stdout")
        written = 0
        reply = bytearray()
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise self._failed(method, f"no reply in {timeout} s")
                for key, _ in selector.select(remaining):
                    if key.data == "stdin":
                        try:
                            written += os.write(
                                stdin, line[written : written + READ_CHUNK_BYTES]
                            )
                        except BlockingIOError:
                            continue
                        except OSError as error:
                            raise self._failed(
                                method, f"the request cannot be written: {error}"
                            ) from error
                        if written >= len(line):
                            selector.unregister(stdin)
                        continue
                    try:
                        chunk = os.read(stdout, READ_CHUNK_BYTES)
                    except BlockingIOError:
                        continue
                    except OSError as error:
                        raise self._failed(
                            method, f"the reply cannot be read: {error}"
                        ) from error
                    if not chunk:
                        status = process.wait(timeout=10)
                        raise self._failed(method, f"it stopped with status {status}")
                    reply.extend(chunk)
                    if len(reply) > MAX_REPLY_BYTES:
                        raise self._failed(method, "the reply is too large")
                    end = reply.find(b"\n")
                    if end < 0:
                        continue
                    if end + 1 != len(reply):
                        # One request has one reply line. More bytes are a second reply
                        # or the start of one: the next call cannot trust its own.
                        raise self._failed(method, "bytes after the reply")
                    if written < len(line):
                        raise self._failed(method, "a reply before the whole request")
                    return bytes(reply[:end])
        except subprocess.TimeoutExpired as error:
            raise self._failed(method, "it does not stop after the end") from error
        finally:
            selector.close()

    def call(
        self, method: str, params: dict[str, Any], timeout: float | None = None
    ) -> dict[str, Any]:
        """Sends one request and returns the `result` object of its reply.

        Raises `PublishError` for an error reply: the process refused the request and
        stays. Raises `HostError` for each other failure; the process is then stopped.
        """
        limit = self.timeout if timeout is None else timeout
        if not math.isfinite(limit) or limit <= 0:
            raise ValueError(f"the time limit is not a positive number: {limit}")
        with self.lock:
            if self.closed:
                raise HostError("the glovebox process is closed")
            cause = self._between_calls()
            if cause is not None:
                # A correct process writes nothing between two calls. This request is
                # not sent to it: it goes to a new process.
                self._failed(method, cause)
            if self.process is None:
                self._start()
            request_id = f"{os.getpid():x}-{next(self.ids):x}"
            request = {
                "jsonrpc": "2.0",
                "id": request_id,
                "method": method,
                "params": params,
            }
            line = json.dumps(request, separators=(",", ":")).encode() + b"\n"
            reply = self._exchange(method, line, limit)
            try:
                result = reply_result(reply, request_id)
            except RpcError as error:
                raise PublishError(error.code, error.message, error.data) from None
            except NoReply as error:
                # The process is out of step with the caller: no later reply of it can
                # be the reply to its request.
                raise self._failed(method, str(error)) from error
            if not isinstance(result, dict):
                raise self._failed(method, "the result is not an object")
            return result

    def close(self) -> None:
        with self.lock:
            self.closed = True
            process = self.process
            self.process = None
            if process is None:
                return
            if process.stdin is not None and not process.stdin.closed:
                try:
                    process.stdin.close()
                except OSError:
                    pass
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
                process.wait()
            if process.stdout is not None and not process.stdout.closed:
                process.stdout.close()

    def __enter__(self) -> RpcClient:
        return self

    def __exit__(self, *exception: object) -> None:
        self.close()


class RpcPool:
    """A fixed number of long-running saml-glovebox JSON-RPC processes.

    `env` and `timeout` are the environment of each process and the time limit of each
    call, as for `RpcClient`.
    """

    def __init__(
        self,
        command: list[str],
        size: int,
        env: Mapping[str, str] | None = None,
        timeout: float = CALL_TIMEOUT_SECONDS,
    ) -> None:
        self.clients: list[RpcClient] = []
        try:
            for _ in range(size):
                self.clients.append(RpcClient(command, env, timeout))
        except BaseException:
            self.close()
            raise
        self.available: queue.Queue[RpcClient] = queue.Queue()
        for client in self.clients:
            self.available.put(client)

    def call(
        self, method: str, params: dict[str, Any], timeout: float | None = None
    ) -> dict[str, Any]:
        client = self.available.get()
        try:
            return client.call(method, params, timeout)
        finally:
            self.available.put(client)

    def close(self) -> None:
        for client in self.clients:
            client.close()

    def __enter__(self) -> RpcPool:
        return self

    def __exit__(self, *exception: object) -> None:
        self.close()


@dataclass
class VerifiedBody:
    """One verified feed body in the CAS."""

    source: Source
    body_sha256: str
    confirmed_at: datetime
    directory: Path
    verified: VerifiedFile
    descriptors: list[DescriptorLine]
    out: str
    newest: bool = True
    # The descriptors of the feed that are not in the bundle.
    skipped: list[SkippedLine] = field(default_factory=list)


def load_verified_bundle(
    cas: Path,
    source: Source,
    body_hash: str,
    confirmed: datetime,
) -> VerifiedBody:
    """Read one complete verified bundle from the CAS."""
    relative = feed_bundle(body_hash, verify_key_for(source))
    directory = cas / relative
    verified_raw = read_json(directory / "verified.json")
    if verified_raw is None:
        raise HostError(f"cannot read verified.json: {directory}")
    # A file of the bundle that does not have the form of its model is an error of the
    # bundle, as a file that cannot be read: the caller goes on with the next bundle.
    try:
        verified = VerifiedFile.model_validate(verified_raw)
        descriptors = [
            DescriptorLine.model_validate(item)
            for item in read_jsonl(directory / "descriptors.jsonl")
        ]
    except ValidationError as error:
        raise HostError(
            f"a file of the bundle has a wrong form: {directory}: "
            f"{error.error_count()} errors"
        ) from error
    # The skipped entities decide what the host publishes: the file must be the one that
    # verified.json names.
    try:
        skipped_bytes = (directory / "skipped.jsonl").read_bytes()
    except OSError as error:
        raise HostError(f"cannot read skipped.jsonl: {directory}") from error
    if sha256_hex(skipped_bytes) != verified.skipped_sha256:
        raise HostError(f"skipped.jsonl is not the file of verified.json: {directory}")
    try:
        skipped = [
            SkippedLine.model_validate(item)
            for item in read_jsonl(directory / "skipped.jsonl")
        ]
    except ValidationError as error:
        raise HostError(f"skipped.jsonl has a wrong form: {directory}") from error
    return VerifiedBody(
        source=source,
        body_sha256=body_hash,
        confirmed_at=confirmed,
        directory=directory,
        verified=verified,
        descriptors=descriptors,
        out=relative,
        skipped=skipped,
    )


def report_skipped(body: VerifiedBody) -> list[SkippedLine]:
    """Log each skipped entity of a body, and return those with a fault.

    No skipped entity is silent. An entity with a fault (each reason that is not in
    SKIPPED_OUT_OF_SCOPE) gets the policy `on_skipped` of its source from the publisher.
    """
    faults: list[SkippedLine] = []
    for line in body.skipped:
        fault = line.reason not in SKIPPED_OUT_OF_SCOPE
        log_event(
            "entity_skipped",
            url=body.source.url,
            body=body.body_sha256,
            entity_id=line.entity_id,
            reason=line.reason,
            message=line.message,
            fault=fault,
        )
        if fault:
            faults.append(line)
    return faults


def verify_document_matches(verified: VerifiedFile, source: Source) -> bool:
    expected = trust_record(source)
    return (
        verified.url == source.url
        and verified.trust.mode == expected["mode"]
        and verified.trust.require_valid_until == expected["require_valid_until"]
        and sorted(verified.trust.certificate_sha256)
        == sorted(expected["certificate_sha256"])
    )


def feed_usable(body: VerifiedBody, source: Source, now: datetime) -> bool:
    if body.verified.feed_valid_until is not None:
        moment = parse_utc(body.verified.feed_valid_until)
        if moment <= now:
            return False
        if moment > now + timedelta(seconds=source.max_validity_seconds):
            return False
    return True


def source_directory(downloads: Path, url: str) -> Path:
    return downloads / sha256_hex(url.encode())


def usable_bodies(
    downloads: Path, source: Source, now: datetime
) -> list[dict[str, Any]]:
    bodies = source_directory(downloads, source.url) / "bodies"
    found: list[dict[str, Any]] = []
    try:
        entries = list(bodies.iterdir())
    except OSError:
        return found
    for entry in entries:
        if not entry.name.endswith(".json") or len(entry.name) != 64 + 5:
            continue
        meta = read_json(entry)
        if meta is None:
            continue
        confirmed_text = meta.get("confirmed_at")
        if not isinstance(confirmed_text, str):
            continue
        try:
            confirmed = parse_utc(confirmed_text)
        except HostError:
            continue
        if (confirmed + timedelta(seconds=source.max_stale_seconds)) <= now:
            continue
        body_hash = entry.name[:64]
        body_path = bodies / f"{body_hash}.xml"
        if not body_path.is_file():
            continue
        found.append(
            {
                "sha256": body_hash,
                "path": body_path,
                "confirmed_at": confirmed,
                "size": meta.get("size", 0),
            }
        )
    found.sort(key=lambda item: (item["confirmed_at"], item["sha256"]), reverse=True)
    return found
