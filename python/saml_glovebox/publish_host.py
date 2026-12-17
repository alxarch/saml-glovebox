"""A reference host program for the agnostic publication commands.

This proof of concept shows the work that a host program does with the `feed.verify`
and `descriptor.sign` methods of the `metadata` and `publish` modes. The host does fetch,
cache, selection, manifest, release and image work. saml-glovebox does all XML and
signature work. This module does not parse or build XML. The host keeps one long-running
process for each mode and sends each request on one line.

Use it with `uv` from the `python` directory:

    uv run python -m saml_glovebox.publish_host run --config publish.toml

Commands:

    fetch    download the configured sources into the host cache
    verify   call `feed.verify` for each unique source
    publish  select descriptors, call `descriptor.sign` and write releases
    images   normalize the logos of current releases in a separate host phase
    prune    remove unreferenced CAS feed, signature and logo files
    run      fetch, verify and publish

The config file is TOML. The channel file is TOML, as in the mdx host. A channel is a
host publication group. The script verifies each unique source one time and uses the
result in each channel. The image phase reads `logos.jsonl` and never calls an XML or
signature command.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import os
import queue
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

EXIT_OK = 0
EXIT_IO = 1
EXIT_INPUT = 2
EXIT_REFUSED = 5

RULES_VERSION = 1
MAX_BODY_BYTES = 160 * 1024 * 1024
MAX_CONFIG_BYTES = 16 * 1024 * 1024
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

# The accepted trust modes of a source.
TRUST_MODES = {"signature", "configured"}


class HostError(Exception):
    """An error of the host program or of saml-glovebox."""


class PublishError(HostError):
    """An error reply from a publish call."""

    def __init__(self, code: Any, message: str, data: Any) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.data = data


@dataclass
class Source:
    """One source of a channel, with its trust settings."""

    url: str
    trust: str
    certificates: list[str]
    require_valid_until: bool
    max_validity_seconds: int
    max_stale_seconds: int
    priority: float = 0.0
    omit: list[str] = field(default_factory=list)


@dataclass
class Channel:
    """One channel: its name, sources and optional logo base URL."""

    name: str
    sources: list[Source]
    assets_base_url: str | None = None


@dataclass
class ImageSettings:
    """The host settings of the separate image phase."""

    work: Path
    logos: Path
    normalize: list[str]
    max_source_bytes: int
    max_png_bytes: int


@dataclass
class Settings:
    """The host settings of the publish file."""

    base: Path
    channels_path: Path
    downloads: Path
    cas: Path
    out: Path
    key: Path
    certificate: Path
    valid_for_seconds: int
    republish_before_seconds: int
    keep_manifests: int
    workers: int
    signature_method: str
    mdrpi_publisher: str | None
    glovebox: list[str]
    images: ImageSettings | None

    def absolute(self, value: str) -> Path:
        path = Path(value)
        if path.is_absolute():
            return path
        return self.base / path


@dataclass
class ChannelConfig:
    """The loaded publish file and channel file."""

    settings: Settings
    channels: list[Channel]

    def sources(self) -> list[Source]:
        """Return each source URL one time, in the order of the channels.

        This list is the verify-once set. Each channel uses the same verified body.
        """
        found: list[Source] = []
        keys: dict[str, str] = {}
        for channel in self.channels:
            for source in channel.sources:
                key = trust_key(source)
                known = keys.get(source.url)
                if known is None:
                    keys[source.url] = key
                    found.append(source)
                elif known != key:
                    raise HostError(
                        f"the source has different trust settings in two channels: {source.url}"
                    )
        return found

    def source(self, url: str) -> Source:
        for source in self.sources():
            if source.url == url:
                return source
        raise HostError(f"the source is not in the config: {url}")


@dataclass
class VerifiedBody:
    """One verified body, with the host metadata of its download."""

    source: Source
    body_sha256: str
    confirmed_at: datetime
    directory: Path
    verified: dict[str, Any]
    descriptors: list[dict[str, Any]]
    out: str = ""
    newest: bool = True


def utc_text(moment: datetime) -> str:
    """Return UTC text with whole seconds."""
    return moment.astimezone(timezone.utc).strftime(TIME_FORMAT)


def parse_utc(text: str) -> datetime:
    """Parse UTC text with whole seconds."""
    try:
        return datetime.strptime(text, TIME_FORMAT).replace(tzinfo=timezone.utc)
    except ValueError as error:
        raise HostError(f"not a UTC time: {text}") from error


def now_utc() -> datetime:
    """Return the present time with whole seconds."""
    return datetime.now(timezone.utc).replace(microsecond=0)


def sha256_hex(data: bytes) -> str:
    """Return the SHA-256 of data as hexadecimal text."""
    return hashlib.sha256(data).hexdigest()


def sha1_hex(text: str) -> str:
    """Return the SHA-1 of text as hexadecimal text."""
    return hashlib.sha1(text.encode()).hexdigest()


def write_json(path: Path, value: Any) -> None:
    """Write JSON to path with a temporary file and a rename."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    data = json.dumps(value, indent=2, sort_keys=True).encode() + b"\n"
    with temporary.open("wb") as file:
        file.write(data)
        file.flush()
        os.fsync(file.fileno())
    os.replace(temporary, path)


def read_json(path: Path) -> dict[str, Any] | None:
    """Read a JSON object, or None if the file does not exist or is not an object."""
    try:
        value = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def log(event: str, **fields: Any) -> None:
    """Write one JSON log line to stderr."""
    record = {"level": "info", "event": event, **fields}
    print(json.dumps(record, sort_keys=True), file=sys.stderr)


def canonical_json(value: Any) -> bytes:
    """Return stable JSON bytes."""
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def trust_key(source: Source) -> str:
    """Return the text of the source settings that must agree in each channel."""
    value = {
        "trust": source.trust,
        "certificates": source.certificates,
        "require_valid_until": source.require_valid_until,
        "max_validity_seconds": source.max_validity_seconds,
        "max_stale_seconds": source.max_stale_seconds,
    }
    return sha256_hex(canonical_json(value))


def require_int(value: Any, name: str, low: int, high: int) -> int:
    """Return an integer in a range, or raise HostError."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise HostError(f"{name} is not an integer")
    if value < low or value > high:
        raise HostError(f"{name} is not from {low} to {high}: {value}")
    return value


def certificate_pem(entry: Any, base: Path) -> str:
    """Read one certificate from a path or an inline TOML value."""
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


def parse_source(table: dict[str, Any], base: Path) -> Source:
    """Read one source table from the channel file."""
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
    if trust not in TRUST_MODES:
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
    return Source(
        url=url,
        trust=trust,
        certificates=certificates,
        require_valid_until=require,
        max_validity_seconds=max_validity,
        max_stale_seconds=max_stale,
        priority=float(priority),
        omit=omit,
    )


def load_image_settings(
    raw: dict[str, Any], base: Path, out: Path
) -> ImageSettings | None:
    """Read the optional [images] table of the publish file."""
    table = raw.get("images")
    if table is None:
        return None
    if not isinstance(table, dict):
        raise HostError("the [images] value is not a table")

    def path_value(name: str, default: Path) -> Path:
        value = table.get(name)
        if value is None:
            return default.resolve()
        if not isinstance(value, str) or not value:
            raise HostError(f"the [images] table has an invalid {name}")
        path = Path(value)
        return (path if path.is_absolute() else base / path).resolve()

    normalize = table.get("normalize")
    if (
        not isinstance(normalize, list)
        or not normalize
        or any(not isinstance(item, str) or not item for item in normalize)
    ):
        raise HostError("images.normalize is not a command array")
    if not any("{input}" in item for item in normalize) or not any(
        "{output}" in item for item in normalize
    ):
        raise HostError("images.normalize needs the {input} and {output} paths")
    return ImageSettings(
        work=path_value("work", base / "images-work"),
        logos=path_value("logos", out / "logos"),
        normalize=[str(item) for item in normalize],
        max_source_bytes=require_int(
            table.get("max_source_bytes", 1024 * 1024),
            "images.max_source_bytes",
            1,
            64 * 1024 * 1024,
        ),
        max_png_bytes=require_int(
            table.get("max_png_bytes", 256 * 1024),
            "images.max_png_bytes",
            1,
            16 * 1024 * 1024,
        ),
    )


def load_config(path: Path) -> ChannelConfig:
    """Read the publish file and the channel file."""
    path = path.resolve()
    try:
        if path.stat().st_size > MAX_CONFIG_BYTES:
            raise HostError(f"the publish file is too large: {path}")
        raw = tomllib.loads(path.read_text())
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise HostError(f"the publish file cannot be read: {path}") from error
    table = raw.get("settings")
    if not isinstance(table, dict):
        raise HostError("the publish file has no [settings] table")
    base = path.parent

    def text(name: str) -> str:
        value = table.get(name)
        if not isinstance(value, str) or not value:
            raise HostError(f"the publish file has no {name}")
        return value

    channels_path = (base / text("channels")).resolve()
    try:
        if channels_path.stat().st_size > MAX_CONFIG_BYTES:
            raise HostError(f"the channel file is too large: {channels_path}")
        channel_raw = tomllib.loads(channels_path.read_text())
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise HostError(f"the channel file cannot be read: {channels_path}") from error

    command = table.get("glovebox", ["saml-glovebox"])
    if (
        not isinstance(command, list)
        or not command
        or any(not isinstance(item, str) or not item for item in command)
    ):
        raise HostError("glovebox is not a command array")
    publisher = table.get("mdrpi_publisher")
    if publisher is not None and (not isinstance(publisher, str) or not publisher):
        raise HostError("mdrpi_publisher is not a non-empty string")
    signature_method = table.get("signature_method", "rsa-sha256")
    if signature_method not in ("rsa-sha256", "rsa-pss-sha256", "ecdsa-sha256"):
        raise HostError(f"signature_method is not permitted: {signature_method}")
    out = (base / text("out")).resolve()
    images = load_image_settings(raw, base, out)
    settings = Settings(
        base=base,
        channels_path=channels_path,
        downloads=(base / text("downloads")).resolve(),
        cas=(base / text("cas")).resolve(),
        out=out,
        key=(base / text("key")).resolve(),
        certificate=(base / text("certificate")).resolve(),
        valid_for_seconds=require_int(
            table.get("valid_for_seconds"), "valid_for_seconds", 3600, 30 * 86400
        ),
        republish_before_seconds=require_int(
            table.get("republish_before_seconds"),
            "republish_before_seconds",
            3600,
            30 * 86400,
        ),
        keep_manifests=require_int(
            table.get("keep_manifests", 3), "keep_manifests", 1, 100
        ),
        workers=require_int(table.get("workers", 4), "workers", 1, 64),
        signature_method=str(signature_method),
        mdrpi_publisher=publisher,
        glovebox=[str(item) for item in command],
        images=images,
    )
    if settings.republish_before_seconds >= settings.valid_for_seconds:
        raise HostError(
            "republish_before_seconds is not smaller than valid_for_seconds"
        )

    channels: list[Channel] = []
    names: set[str] = set()
    for name, value in channel_raw.items():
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
            parsed = parse_source(item, channels_path.parent)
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
    config = ChannelConfig(settings=settings, channels=channels)
    config.sources()
    return config


# ---- Host download cache ----


def source_directory(settings: Settings, url: str) -> Path:
    """Return the host cache directory of a source."""
    return settings.downloads / sha256_hex(url.encode())


def usable_bodies(
    settings: Settings, source: Source, now: datetime
) -> list[dict[str, Any]]:
    """Return the bodies of a source in its max_stale limit, newest first."""
    bodies = source_directory(settings, source.url) / "bodies"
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
        if (confirmed + _seconds(source.max_stale_seconds)) <= now:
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


def _seconds(value: int) -> timedelta:
    """Return a time span of a number of seconds."""
    return timedelta(seconds=value)


def confirm_body(bodies: Path, body_hash: str, now: datetime) -> None:
    """Set confirmed_at of a body that the source served again."""
    path = bodies / f"{body_hash}.json"
    meta = read_json(path) or {}
    meta["confirmed_at"] = utc_text(now)
    meta.setdefault("fetched_at", utc_text(now))
    body = bodies / f"{body_hash}.xml"
    if "size" not in meta and body.exists():
        meta["size"] = body.stat().st_size
    write_json(path, meta)


def fetch_bytes(
    url: str,
    timeout: float = 30.0,
    etag: str | None = None,
    last_modified: str | None = None,
) -> tuple[int, bytes | None, dict[str, str]]:
    """Fetch one URL. Return status, bytes and response headers. 304 has no bytes."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme == "file":
        path = Path(urllib.request.url2pathname(parsed.path))
        if not path.is_file():
            raise HostError(f"the file source does not exist: {path}")
        if path.stat().st_size > MAX_BODY_BYTES:
            raise HostError(f"the body is larger than {MAX_BODY_BYTES} bytes")
        return 200, path.read_bytes(), {}
    if parsed.scheme not in ("http", "https"):
        raise HostError(f"the source URL is not http, https or file: {url}")
    headers = {"Accept": "application/samlmetadata+xml, application/xml;q=0.9"}
    if isinstance(etag, str) and etag:
        headers["If-None-Match"] = etag
    if isinstance(last_modified, str) and last_modified:
        headers["If-Modified-Since"] = last_modified
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = response.read(MAX_BODY_BYTES + 1)
            if len(data) > MAX_BODY_BYTES:
                raise HostError(f"the body is larger than {MAX_BODY_BYTES} bytes")
            headers = {key.lower(): value for key, value in response.headers.items()}
            return int(response.status), data, headers
    except urllib.error.HTTPError as error:
        if error.code == 304:
            headers = {key.lower(): value for key, value in error.headers.items()}
            return 304, None, headers
        raise HostError(f"HTTP status {error.code}: {url}") from error
    except (urllib.error.URLError, TimeoutError) as error:
        raise HostError(f"the download failed: {url}: {error}") from error


def fetch_source(settings: Settings, source: Source, now: datetime) -> None:
    """Download one source into the host cache."""
    directory = source_directory(settings, source.url)
    bodies = directory / "bodies"
    bodies.mkdir(parents=True, exist_ok=True)
    write_json(directory / "source.json", {"url": source.url})
    latest_path = directory / "latest.json"
    latest = read_json(latest_path) or {}
    try:
        status, data, headers = fetch_bytes(
            source.url,
            etag=latest.get("etag") if isinstance(latest.get("etag"), str) else None,
            last_modified=(
                latest.get("last_modified")
                if isinstance(latest.get("last_modified"), str)
                else None
            ),
        )
        if status == 304:
            body_hash = str(latest.get("body", ""))
            if not re.fullmatch(r"[0-9a-f]{64}", body_hash):
                raise HostError(f"a 304 reply has no known body: {source.url}")
            confirm_body(bodies, body_hash, now)
            outcome = "not_modified"
        else:
            assert data is not None
            body_hash = sha256_hex(data)
            body_path = bodies / f"{body_hash}.xml"
            if body_path.exists():
                confirm_body(bodies, body_hash, now)
                outcome = "same"
            else:
                temporary = bodies / f".download-{os.getpid()}.tmp"
                temporary.write_bytes(data)
                os.replace(temporary, body_path)
                write_json(
                    bodies / f"{body_hash}.json",
                    {
                        "size": len(data),
                        "fetched_at": utc_text(now),
                        "confirmed_at": utc_text(now),
                    },
                )
                outcome = "new"
        write_json(
            latest_path,
            {
                "time": utc_text(now),
                "status": status,
                "body": body_hash,
                "etag": headers.get("etag", latest.get("etag")),
                "last_modified": headers.get(
                    "last-modified", latest.get("last_modified")
                ),
            },
        )
        log("feed_fetched", url=source.url, outcome=outcome, body=body_hash)
    except HostError as error:
        log("feed_download_failed", url=source.url, error=str(error))


def fetch_all(config: ChannelConfig, now: datetime) -> None:
    """Fetch each source of the config."""
    config.settings.downloads.mkdir(parents=True, exist_ok=True)
    for source in config.sources():
        fetch_source(config.settings, source, now)


# ---- Glovebox command calls ----


def certificate_sha256_pem(text: str) -> str:
    """Return the SHA-256 of the DER bytes of a PEM certificate."""
    body = "".join(
        line for line in text.splitlines() if line and not line.startswith("-----")
    )
    try:
        der = base64.b64decode(body, validate=True)
    except ValueError as error:
        raise HostError("the certificate is not valid PEM") from error
    return sha256_hex(der)


def verify_key_for(source: Source) -> str:
    """Return the content-addressed verification policy key."""
    certificate_hashes = sorted(
        certificate_sha256_pem(text) for text in source.certificates
    )
    trust = {
        "mode": source.trust,
        "certificate_sha256": (
            certificate_hashes if source.trust == "signature" else []
        ),
        "require_valid_until": source.require_valid_until,
    }
    document = {
        "rules_version": RULES_VERSION,
        "url": source.url,
        "trust": trust,
    }
    return sha256_hex(canonical_json(document))


def source_params(source: Source) -> dict[str, Any]:
    """Return the inline source object of the feed.verify request."""
    if source.trust == "signature":
        trust: dict[str, Any] = {
            "mode": "signature",
            "certificates": source.certificates,
            "require_valid_until": source.require_valid_until,
        }
    else:
        trust = {
            "mode": "configured",
            "require_valid_until": source.require_valid_until,
        }
    return {"url": source.url, "trust": trust}


def publication_params(value: Any) -> dict[str, Any] | None:
    """Return the PublicationInfo parameter object, or None."""
    if value is None:
        return None
    if not isinstance(value, dict):
        return None
    publisher = value.get("publisher")
    if not isinstance(publisher, str) or not publisher:
        return None
    creation = value.get("creation_instant")
    publication_id = value.get("publication_id")
    return {
        "publisher": publisher,
        "creation_instant": creation if isinstance(creation, str) else None,
        "publication_id": publication_id if isinstance(publication_id, str) else None,
    }


def metadata_command(settings: Settings) -> list[str]:
    """Return the command of one metadata mode JSON-RPC process."""
    return [
        *settings.glovebox,
        "metadata",
        "jsonrpc",
        "--metadata-trust",
        "source",
    ]


def publish_command(settings: Settings) -> list[str]:
    """Return the command of one publish mode JSON-RPC process."""
    return [
        *settings.glovebox,
        "publish",
        "jsonrpc",
        "--key",
        str(settings.key.resolve()),
        "--certificate",
        str(settings.certificate.resolve()),
    ]


class RpcClient:
    """One long-running saml-glovebox JSON-RPC process."""

    def __init__(self, command: list[str]) -> None:
        self.command = command
        self.process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=None,
            text=True,
            bufsize=1,
        )
        self.lock = threading.Lock()
        self.next_id = 1

    def call(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        """Send one request and return its result."""
        with self.lock:
            if self.process.stdin is None or self.process.stdout is None:
                raise HostError("the glovebox process is closed")
            request_id = self.next_id
            self.next_id += 1
            request = {
                "jsonrpc": "2.0",
                "id": request_id,
                "method": method,
                "params": params,
            }
            try:
                self.process.stdin.write(
                    json.dumps(request, separators=(",", ":")) + "\n"
                )
                self.process.stdin.flush()
                line = self.process.stdout.readline()
            except (BrokenPipeError, OSError) as error:
                raise HostError(f"the glovebox process failed: {error}") from error
            if not line:
                status = self.process.wait(timeout=10)
                raise HostError(f"the glovebox process stopped with status {status}")
            try:
                reply = json.loads(line)
            except ValueError as error:
                raise HostError("the publish reply is not JSON") from error
            if not isinstance(reply, dict) or reply.get("jsonrpc") != "2.0":
                raise HostError("the publish reply is not JSON-RPC 2.0")
            if "error" in reply:
                error = reply["error"]
                if not isinstance(error, dict):
                    raise HostError("the publish error is not an object")
                raise PublishError(
                    error.get("code"),
                    str(error.get("message", "")),
                    error.get("data"),
                )
            result = reply.get("result")
            if not isinstance(result, dict):
                raise HostError("the publish result is not an object")
            return result

    def close(self) -> None:
        if self.process.stdin is not None and not self.process.stdin.closed:
            try:
                self.process.stdin.close()
            except OSError:
                pass
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        if self.process.stdout is not None and not self.process.stdout.closed:
            self.process.stdout.close()

    def __enter__(self) -> RpcClient:
        return self

    def __exit__(self, *exception: object) -> None:
        self.close()


class RpcPool:
    """A fixed number of long-running saml-glovebox JSON-RPC processes."""

    def __init__(self, command: list[str], size: int) -> None:
        self.clients = [RpcClient(command) for _ in range(size)]
        self.available: queue.Queue[RpcClient] = queue.Queue()
        for client in self.clients:
            self.available.put(client)

    def call(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        client = self.available.get()
        try:
            return client.call(method, params)
        finally:
            self.available.put(client)

    def close(self) -> None:
        for client in self.clients:
            client.close()

    def __enter__(self) -> RpcPool:
        return self

    def __exit__(self, *exception: object) -> None:
        self.close()


def verify_body(
    settings: Settings,
    source: Source,
    body_hash: str,
    body_path: Path,
    now: datetime,
    client: RpcClient | RpcPool,
) -> tuple[bool, Path]:
    """Call feed.verify for one body. Return (verified, directory)."""
    target = settings.cas / "feeds" / body_hash / verify_key_for(source)
    if (target / "verified.json").is_file():
        log("already_verified", url=source.url, body=body_hash)
        return True, target
    settings.cas.mkdir(parents=True, exist_ok=True)
    params = {
        "version": 1,
        "input": str(body_path.resolve()),
        "out_dir": str(settings.cas.resolve()),
        "source": source_params(source),
    }
    try:
        result = client.call("feed.verify", params)
    except PublishError as error:
        data = error.data if isinstance(error.data, dict) else {}
        log(
            "body_refused",
            url=source.url,
            body=body_hash,
            reason=data.get("reason"),
            detail=data.get("detail"),
            message=error.message,
        )
        return False, target
    out = result.get("out")
    if not isinstance(out, str):
        raise HostError(f"feed.verify returned no out path for {source.url}")
    target = settings.cas / out
    if not (target / "verified.json").is_file():
        raise HostError(f"feed.verify did not write verified.json for {source.url}")
    log("body_verified", url=source.url, body=body_hash, out=out)
    return True, target


def load_verified(
    settings: Settings,
    source: Source,
    directory: Path,
    body_hash: str,
    confirmed: datetime,
) -> VerifiedBody:
    """Read the JSON output of `feed.verify`."""
    verified = read_json(directory / "verified.json")
    if verified is None:
        raise HostError(f"cannot read verified.json: {directory}")
    descriptors: list[dict[str, Any]] = []
    try:
        lines = (directory / "descriptors.jsonl").read_text().splitlines()
    except OSError as error:
        raise HostError(f"cannot read descriptors.jsonl: {directory}") from error
    for line in lines:
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except ValueError as error:
            raise HostError(f"descriptors.jsonl is not JSON: {directory}") from error
        if not isinstance(value, dict):
            raise HostError(f"a descriptor line is not an object: {directory}")
        descriptors.append(value)
    try:
        relative = directory.resolve().relative_to(settings.cas.resolve()).as_posix()
    except ValueError:
        relative = ""
    return VerifiedBody(
        source=source,
        body_sha256=body_hash,
        confirmed_at=confirmed,
        directory=directory,
        verified=verified,
        descriptors=descriptors,
        out=relative,
    )


def feed_usable(body: VerifiedBody, source: Source, now: datetime) -> bool:
    """Apply the host feed time policy to a verified body."""
    feed_valid = body.verified.get("feed_valid_until")
    if isinstance(feed_valid, str):
        moment = parse_utc(feed_valid)
        if moment <= now:
            return False
        if moment > now + _seconds(source.max_validity_seconds):
            return False
    return True


def verify_source(
    config: ChannelConfig, source: Source, now: datetime, pool: RpcPool
) -> VerifiedBody | None:
    """Verify the newest usable body of one source."""
    for index, body in enumerate(usable_bodies(config.settings, source, now)):
        verified, directory = verify_body(
            config.settings,
            source,
            body["sha256"],
            body["path"],
            now,
            pool,
        )
        if not verified:
            continue
        loaded = load_verified(
            config.settings,
            source,
            directory,
            body["sha256"],
            body["confirmed_at"],
        )
        if not feed_usable(loaded, source, now):
            log(
                "feed_not_usable",
                url=source.url,
                body=body["sha256"],
                reason="time policy",
            )
            continue
        loaded.newest = index == 0
        if index != 0:
            log(
                "older_body",
                url=source.url,
                body=body["sha256"],
                confirmed_at=utc_text(body["confirmed_at"]),
            )
        return loaded
    log("feed_not_verified", url=source.url)
    return None


def verify_all(config: ChannelConfig, now: datetime) -> dict[str, VerifiedBody]:
    """Verify the newest usable body of each unique source."""
    config.settings.cas.mkdir(parents=True, exist_ok=True)
    sources = config.sources()
    size = max(1, min(config.settings.workers, len(sources)))
    results: dict[str, VerifiedBody] = {}
    with RpcPool(metadata_command(config.settings), size) as pool:

        def verify_one(source: Source) -> tuple[str, VerifiedBody | None]:
            return source.url, verify_source(config, source, now, pool)

        with ThreadPoolExecutor(max_workers=size) as executor:
            for url, body in executor.map(verify_one, sources):
                if body is not None:
                    results[url] = body
    return results


# ---- Host selection ----


@dataclass
class Selected:
    """One selected descriptor of a channel."""

    entity_id: str
    descriptor_hash: str
    descriptor: dict[str, Any]
    source_index: int
    body: VerifiedBody


def select_descriptors(
    channel: Channel, verified: dict[str, VerifiedBody], now: datetime
) -> tuple[dict[str, Selected] | None, dict[str, int]]:
    """Select one descriptor for each entity. Return None if a source has no body."""
    best: dict[str, Selected] = {}
    skipped: dict[str, int] = {}

    def skip(reason: str) -> None:
        skipped[reason] = skipped.get(reason, 0) + 1

    for index, channel_source in enumerate(channel.sources):
        body = verified.get(channel_source.url)
        if body is None:
            log(
                "channel_not_published",
                channel=channel.name,
                url=channel_source.url,
                reason="the source has no verified body",
            )
            return None, skipped
        omit = set(channel_source.omit)
        for descriptor in body.descriptors:
            entity_id = descriptor.get("entity_id")
            digest = descriptor.get("sha256")
            if not isinstance(entity_id, str) or not isinstance(digest, str):
                skip("invalid")
                continue
            if entity_id in omit:
                skip("omit")
                continue
            roles = descriptor.get("roles", [])
            if not isinstance(roles, list) or not any(
                role in ("idp", "sp") for role in roles
            ):
                skip("no_role")
                continue
            valid_text = descriptor.get("valid_until")
            if isinstance(valid_text, str) and parse_utc(valid_text) <= now:
                skip("expired")
                continue
            offer = Selected(entity_id, digest, descriptor, index, body)
            current = best.get(entity_id)
            if current is None:
                best[entity_id] = offer
                continue
            current_source = channel.sources[current.source_index]
            offer_priority = channel_source.priority
            if offer_priority > current_source.priority:
                best[entity_id] = offer
            elif (
                offer_priority == current_source.priority
                and digest < current.descriptor_hash
            ):
                best[entity_id] = offer
    return best, skipped


def effective_limit(
    selected: Selected, config: ChannelConfig, now: datetime
) -> datetime:
    """Return max_valid_until before the publisher certificate cap."""
    limits = [now + _seconds(config.settings.valid_for_seconds)]
    descriptor_valid = selected.descriptor.get("valid_until")
    if isinstance(descriptor_valid, str):
        limits.append(parse_utc(descriptor_valid))
    feed_valid = selected.body.verified.get("feed_valid_until")
    if isinstance(feed_valid, str):
        limits.append(parse_utc(feed_valid))
    source = selected.body.source
    limits.append(selected.body.confirmed_at + _seconds(source.max_stale_seconds))
    return min(limits)


# ---- Host release and signing ----


def certificate_sha256(path: Path) -> str:
    """Return the SHA-256 of the DER bytes of a PEM certificate file."""
    try:
        text = path.read_text()
    except OSError as error:
        raise HostError(f"the certificate cannot be read: {path}") from error
    return certificate_sha256_pem(text)


def inputs_key(settings: Settings) -> tuple[str, dict[str, Any]]:
    """Return the host signing-input key and its JSON form."""
    cert_sha = certificate_sha256(settings.certificate)
    publisher = settings.mdrpi_publisher or ""
    text = f"{cert_sha}\n{publisher}\n{RULES_VERSION}"
    inputs = {
        "certificate_sha256": cert_sha,
        "mdrpi_publisher": settings.mdrpi_publisher,
        "rules_version": RULES_VERSION,
    }
    return sha256_hex(text.encode())[:16], inputs


def selection_digest(selected: dict[str, Selected]) -> str:
    """Return the digest of a selection."""
    lines = []
    for entity_id in sorted(selected):
        item = selected[entity_id]
        lines.append(f"{entity_id}\t{item.descriptor_hash}\n")
    return sha256_hex("".join(lines).encode())


def compact_time(moment: datetime) -> str:
    """Return compact UTC time for a name."""
    return utc_text(moment).replace("-", "").replace(":", "")


def sign_selected(
    config: ChannelConfig,
    channel: Channel,
    selected: Selected,
    manifest_id: str,
    now: datetime,
    pool: RpcPool,
) -> dict[str, Any]:
    """Call descriptor.sign for one selected descriptor."""
    settings = config.settings
    descriptor_path = (
        selected.body.directory / "descriptors" / f"{selected.descriptor_hash}.xml"
    )
    if not descriptor_path.is_file():
        raise HostError(f"the descriptor file does not exist: {descriptor_path}")
    max_valid = effective_limit(selected, config, now)
    mdrpi = None
    if settings.mdrpi_publisher is not None:
        mdrpi = {
            "publisher": settings.mdrpi_publisher,
            "creation_instant": utc_text(now),
            "publication_id": manifest_id,
        }
    params: dict[str, Any] = {
        "version": 1,
        "input": str(descriptor_path.resolve()),
        "out_dir": str(settings.cas.resolve()),
        "now": utc_text(now),
        "max_valid_until": utc_text(max_valid),
        "signature_method": settings.signature_method,
        "mdrpi": mdrpi,
        "feed_publication": publication_params(
            selected.body.verified.get("publication")
        ),
        "assets_base_url": channel.assets_base_url,
    }
    summary = pool.call("descriptor.sign", params)
    out = summary.get("out")
    if not isinstance(out, str):
        raise HostError(
            f"descriptor.sign returned no out path for {selected.entity_id}"
        )
    bundle = settings.cas / out
    sidecar = read_json(bundle / "result.json")
    if sidecar is None:
        raise HostError(f"descriptor.sign wrote no result for {selected.entity_id}")
    try:
        signed = (bundle / "signed.xml").read_bytes()
    except OSError as error:
        raise HostError(
            f"descriptor.sign wrote no signed.xml for {selected.entity_id}"
        ) from error
    sidecar["_signed_xml"] = signed
    sidecar["_out"] = out
    return sidecar


def current_manifest(config: ChannelConfig, channel: Channel) -> dict[str, Any] | None:
    """Return the manifest of the current release of a channel."""
    path = config.settings.out / channel.name / "current" / "manifest.json"
    value = read_json(path)
    return value if isinstance(value, dict) else None


def channel_is_current(
    config: ChannelConfig,
    channel: Channel,
    selected: dict[str, Selected],
    verified: dict[str, VerifiedBody],
    manifest: dict[str, Any],
    signing_inputs: dict[str, Any],
    now: datetime,
) -> bool:
    """True if the current manifest already names this release."""
    renew_at = now + _seconds(config.settings.republish_before_seconds)
    if manifest.get("digest") != selection_digest(selected):
        return False
    if manifest.get("signing_inputs") != signing_inputs:
        return False
    logos = manifest.get("logos")
    expected_base = channel.assets_base_url
    if expected_base is None:
        if logos is not None:
            return False
    elif not isinstance(logos, dict) or logos.get("base_url") != expected_base:
        return False
    valid_text = manifest.get("valid_until")
    if not isinstance(valid_text, str) or parse_utc(valid_text) <= renew_at:
        return False
    sources = manifest.get("sources")
    if not isinstance(sources, list) or len(sources) != len(channel.sources):
        return False
    for index, channel_source in enumerate(channel.sources):
        source = channel_source.url
        body = verified.get(source)
        entry = sources[index]
        if body is None or not isinstance(entry, dict):
            return False
        if entry.get("url") != source or entry.get("body_sha256") != body.body_sha256:
            return False
        if body.confirmed_at + _seconds(body.source.max_stale_seconds) <= renew_at:
            return False
        feed_valid = body.verified.get("feed_valid_until")
        if isinstance(feed_valid, str) and parse_utc(feed_valid) <= renew_at:
            return False
    entities = config.settings.out / channel.name / "current" / "entities"
    try:
        xml_files = sum(1 for item in entities.iterdir() if item.suffix == ".xml")
        json_files = sum(1 for item in entities.iterdir() if item.suffix == ".json")
    except OSError:
        return False
    return xml_files == json_files == len(selected)


def clean_manifests(settings: Settings, channel: Channel, current_id: str) -> None:
    """Remove old manifests beyond keep_manifests, keeping the current one."""
    manifests = settings.out / channel.name / "manifests"
    try:
        names = sorted(
            entry.name
            for entry in manifests.iterdir()
            if entry.is_dir() and entry.name != current_id
        )
    except OSError:
        return
    keep_other = max(0, settings.keep_manifests - 1)
    for name in names[:-keep_other] if keep_other else names:
        shutil.rmtree(manifests / name, ignore_errors=True)
        log("manifest_removed", channel=channel.name, manifest=name)


def write_release(
    config: ChannelConfig,
    channel: Channel,
    selected: dict[str, Selected],
    skipped: dict[str, int],
    verified_bodies: dict[str, VerifiedBody],
    now: datetime,
    pool: RpcPool,
) -> bool:
    """Sign selected descriptors and write one host release. Return True if written."""
    settings = config.settings
    key, signing_inputs = inputs_key(settings)
    digest = selection_digest(selected)
    current = current_manifest(config, channel)
    if current is not None and channel_is_current(
        config, channel, selected, verified_bodies, current, signing_inputs, now
    ):
        log(
            "channel_current", channel=channel.name, manifest=current.get("manifest_id")
        )
        return False

    manifest_id = f"{compact_time(now)}-{digest[:12]}-{key[:8]}"
    manifests = settings.out / channel.name / "manifests"
    number = 2
    base_id = manifest_id
    while (manifests / manifest_id).exists():
        manifest_id = f"{base_id}-{number}"
        number += 1

    temporary = manifests / f".{manifest_id}.tmp"
    if temporary.exists():
        shutil.rmtree(temporary)
    entities_dir = temporary / "entities"
    entities_dir.mkdir(parents=True)

    entity_lines: list[list[Any]] = []
    manifest_sources: list[dict[str, Any]] = []
    for channel_source in channel.sources:
        body = verified_bodies[channel_source.url]
        manifest_sources.append(
            {
                "url": body.source.url,
                "body_sha256": body.body_sha256,
                "confirmed_at": utc_text(body.confirmed_at),
                "newest": body.newest,
                "feed_valid_until": body.verified.get("feed_valid_until"),
                "publication": body.verified.get("publication"),
                "out": body.out,
            }
        )

    manifest_valid = now + _seconds(settings.valid_for_seconds)
    logos: dict[str, str] = {}
    logos_key = None
    if channel.assets_base_url is not None:
        logos_key = sha256_hex(channel.assets_base_url.encode())[:16]
    entity_ids = sorted(selected)

    def sign_one(entity_id: str) -> dict[str, Any]:
        return sign_selected(
            config, channel, selected[entity_id], manifest_id, now, pool
        )

    with ThreadPoolExecutor(max_workers=config.settings.workers) as executor:
        results = list(executor.map(sign_one, entity_ids))
    signatures: list[str] = []
    for entity_id, result in zip(entity_ids, results):
        item = selected[entity_id]
        signed = result.pop("_signed_xml")
        signature_out = result.pop("_out", None)
        if isinstance(signature_out, str):
            signatures.append(signature_out)
        name = sha1_hex(entity_id)
        (entities_dir / f"{name}.xml").write_bytes(signed)
        facts = result.get("facts")
        if not isinstance(facts, dict):
            raise HostError(f"descriptor sign returned no facts for {entity_id}")
        write_json(entities_dir / f"{name}.json", facts)
        valid_text = result.get("valid_until")
        if not isinstance(valid_text, str):
            raise HostError(f"descriptor sign returned no valid_until for {entity_id}")
        manifest_valid = min(manifest_valid, parse_utc(valid_text))
        item_logos = result.get("logos", [])
        has_logo = False
        if isinstance(item_logos, list):
            for logo in item_logos:
                if (
                    isinstance(logo, dict)
                    and isinstance(logo.get("path"), str)
                    and isinstance(logo.get("text"), str)
                ):
                    logos[logo["path"]] = logo["text"]
                    has_logo = True
        entity_lines.append(
            [
                entity_id,
                item.source_index,
                item.descriptor_hash,
                valid_text,
                result.get("removed_publication"),
                logos_key if channel.assets_base_url is not None and has_logo else None,
            ]
        )

    (temporary / "entities.jsonl").write_text(
        "".join(json.dumps(line, separators=(",", ":")) + "\n" for line in entity_lines)
    )
    logos_lines = [[path, logos[path]] for path in sorted(logos)]
    (temporary / "logos.jsonl").write_text(
        "".join(json.dumps(line, separators=(",", ":")) + "\n" for line in logos_lines)
    )
    manifest = {
        "channel": channel.name,
        "manifest_id": manifest_id,
        "published_at": utc_text(now),
        "digest": digest,
        "valid_until": utc_text(manifest_valid),
        "signing_inputs": signing_inputs,
        "sources": manifest_sources,
        "entities": len(entity_lines),
        "skipped": skipped,
        "signatures": sorted(set(signatures)),
        "logos": (
            {"base_url": channel.assets_base_url, "count": len(logos_lines)}
            if channel.assets_base_url is not None
            else None
        ),
    }
    write_json(temporary / "manifest.json", manifest)
    final = manifests / manifest_id
    os.replace(temporary, final)
    link_temporary = settings.out / channel.name / ".current.tmp"
    try:
        link_temporary.unlink()
    except FileNotFoundError:
        pass
    os.symlink(f"manifests/{manifest_id}", link_temporary)
    os.replace(link_temporary, settings.out / channel.name / "current")
    clean_manifests(settings, channel, manifest_id)
    log(
        "channel_published",
        channel=channel.name,
        manifest=manifest_id,
        entities=len(entity_lines),
        valid_until=utc_text(manifest_valid),
    )
    return True


def write_channels_index(config: ChannelConfig, now: datetime) -> None:
    """Write the OCI packaging index of the current channel releases."""
    channels: dict[str, Any] = {}
    for channel in config.channels:
        manifest = current_manifest(config, channel)
        if manifest is None:
            continue
        manifest_id = manifest.get("manifest_id")
        if not isinstance(manifest_id, str):
            continue
        channels[channel.name] = {
            "manifest": f"{channel.name}/manifests/{manifest_id}",
            "manifest_id": manifest_id,
            "published_at": manifest.get("published_at"),
            "valid_until": manifest.get("valid_until"),
            "digest": manifest.get("digest"),
            "entities": manifest.get("entities", 0),
            "logos": manifest.get("logos"),
        }
    config.settings.out.mkdir(parents=True, exist_ok=True)
    write_json(
        config.settings.out / "channels.json",
        {"version": 1, "updated_at": utc_text(now), "channels": channels},
    )


def prune_cas(config: ChannelConfig) -> dict[str, int]:
    """Remove unreferenced feed bundles, signature bundles and logo sources."""
    feed_references: set[str] = set()
    signature_references: set[str] = set()
    logo_references: set[str] = set()
    for channel in config.channels:
        manifest = current_manifest(config, channel)
        if manifest is None:
            continue
        sources = manifest.get("sources")
        if isinstance(sources, list):
            for source in sources:
                if isinstance(source, dict) and isinstance(source.get("out"), str):
                    feed_references.add(source["out"])
        signatures = manifest.get("signatures")
        if isinstance(signatures, list):
            for signature in signatures:
                if isinstance(signature, str):
                    signature_references.add(signature)
        logos_path = config.settings.out / channel.name / "current" / "logos.jsonl"
        if logos_path.is_file():
            for path, _ in parse_logos(logos_path):
                logo_references.add(path + ".source")
    cas = config.settings.cas
    removed = {"feeds": 0, "signatures": 0, "logos": 0}
    feeds = cas / "feeds"
    if feeds.is_dir():
        for body_dir in feeds.iterdir():
            if not body_dir.is_dir():
                continue
            for bundle in body_dir.iterdir():
                relative = bundle.relative_to(cas).as_posix()
                if not bundle.is_dir() or relative not in feed_references:
                    if bundle.is_dir():
                        shutil.rmtree(bundle, ignore_errors=True)
                    else:
                        bundle.unlink(missing_ok=True)
                    removed["feeds"] += 1
            try:
                body_dir.rmdir()
            except OSError:
                pass
    signatures = cas / "signatures"
    if signatures.is_dir():
        for descriptor_dir in signatures.iterdir():
            if not descriptor_dir.is_dir():
                continue
            for bundle in descriptor_dir.iterdir():
                relative = bundle.relative_to(cas).as_posix()
                if not bundle.is_dir() or relative not in signature_references:
                    if bundle.is_dir():
                        shutil.rmtree(bundle, ignore_errors=True)
                    else:
                        bundle.unlink(missing_ok=True)
                    removed["signatures"] += 1
            try:
                descriptor_dir.rmdir()
            except OSError:
                pass
    logos = cas / "logos"
    if logos.is_dir():
        for item in logos.iterdir():
            if item.name not in logo_references:
                if item.is_dir():
                    shutil.rmtree(item, ignore_errors=True)
                else:
                    item.unlink(missing_ok=True)
                removed["logos"] += 1
    log(
        "cas_pruned",
        feeds=removed["feeds"],
        signatures=removed["signatures"],
        logos=removed["logos"],
    )
    return removed


def publish_all(config: ChannelConfig, now: datetime) -> int:
    """Select and publish each channel of the config."""
    verified = verify_all(config, now)
    status = EXIT_OK
    with RpcPool(publish_command(config.settings), config.settings.workers) as pool:
        for channel in config.channels:
            selected, skipped = select_descriptors(channel, verified, now)
            if selected is None:
                status = 4
                continue
            try:
                write_release(config, channel, selected, skipped, verified, now, pool)
            except HostError as error:
                log("channel_publish_failed", channel=channel.name, error=str(error))
                status = 1
    write_channels_index(config, now)
    prune_cas(config)
    return status


# ---- Host image phase ----


PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
LOGO_PATH = re.compile(r"^[0-9a-f]{64}\.png$")


def parse_logos(path: Path) -> list[tuple[str, str]]:
    """Read a host logos.jsonl file. Each line is [path, source]."""
    try:
        lines = path.read_text().splitlines()
    except OSError as error:
        raise HostError(f"cannot read logos.jsonl: {path}") from error
    logos: list[tuple[str, str]] = []
    for line in lines:
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except ValueError as error:
            raise HostError(f"a logos.jsonl line is not JSON: {path}") from error
        if (
            not isinstance(value, list)
            or len(value) != 2
            or not all(isinstance(item, str) for item in value)
            or not LOGO_PATH.match(value[0])
            or not value[1]
        ):
            raise HostError(f"a logos.jsonl line is not [path, source]: {path}")
        logos.append((value[0], value[1]))
    return logos


def collect_wanted_logos(config: ChannelConfig) -> dict[str, str]:
    """Merge the logos of each current channel release by path."""
    wanted: dict[str, str] = {}
    for channel in config.channels:
        path = config.settings.out / channel.name / "current" / "logos.jsonl"
        if not path.is_file():
            continue
        for logo_path, source in parse_logos(path):
            known = wanted.get(logo_path)
            if known is not None and known != source:
                raise HostError(f"a logo path has two sources: {logo_path}")
            wanted[logo_path] = source
    return wanted


def public_host(hostname: str) -> None:
    """Refuse a host name that resolves to a non-public address."""
    try:
        addresses = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except socket.gaierror as error:
        raise HostError(f"the logo host cannot be resolved: {hostname}") from error
    for family, _, _, _, sockaddr in addresses:
        address = ipaddress.ip_address(sockaddr[0])
        if family == socket.AF_INET6:
            address = address.ipv4_mapped or address
        if not address.is_global:
            raise HostError(f"the logo host has a non-public address: {hostname}")


def logo_source_bytes(source: str, max_bytes: int) -> bytes:
    """Return the source bytes of a logo text. The source is a URL or a data URL."""
    if source.startswith("data:"):
        header, separator, encoded = source[5:].partition(",")
        if not separator or not header.endswith(";base64"):
            raise HostError("the logo data URL is not data:<type>;base64,<data>")
        if len(encoded) > ((max_bytes + 2) // 3) * 4:
            raise HostError(f"the logo data URL is larger than {max_bytes} bytes")
        try:
            data = base64.b64decode(encoded, validate=True)
        except ValueError as error:
            raise HostError("the logo data URL is not base64") from error
        if len(data) > max_bytes:
            raise HostError(f"the logo data URL is larger than {max_bytes} bytes")
        return data
    parsed = urllib.parse.urlparse(source)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise HostError(f"the logo source is not an http or https URL: {source}")
    public_host(parsed.hostname)
    request = urllib.request.Request(
        source, headers={"Accept": "image/*", "User-Agent": "saml-glovebox-poc-images"}
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            final = urllib.parse.urlparse(response.geturl())
            if final.scheme not in ("http", "https") or not final.hostname:
                raise HostError(
                    f"the logo redirect is not an http or https URL: {source}"
                )
            public_host(final.hostname)
            data = response.read(max_bytes + 1)
    except (urllib.error.URLError, TimeoutError) as error:
        raise HostError(f"the logo download failed: {source}: {error}") from error
    if len(data) > max_bytes:
        raise HostError(f"the logo source is larger than {max_bytes} bytes")
    return data


def normalize_logo(
    images: ImageSettings, path: str, source: str, now: datetime
) -> dict[str, Any]:
    """Get one source image, normalize it to PNG and store it in the logos directory."""
    data = logo_source_bytes(source, images.max_source_bytes)
    source_sha256 = sha256_hex(data)
    sources = images.work / "sources"
    pngs = images.work / "pngs"
    sources.mkdir(parents=True, exist_ok=True)
    pngs.mkdir(parents=True, exist_ok=True)
    input_path = sources / path
    output_path = pngs / path
    input_path.write_bytes(data)
    try:
        output_path.unlink()
    except FileNotFoundError:
        pass
    command = [
        argument.replace("{input}", str(input_path)).replace(
            "{output}", str(output_path)
        )
        for argument in images.normalize
    ]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise HostError(
            f"the image normalizer failed with status {result.returncode}: {detail}"
        )
    try:
        png = output_path.read_bytes()
    except OSError as error:
        raise HostError(f"the image normalizer wrote no PNG: {output_path}") from error
    if not png.startswith(PNG_SIGNATURE):
        raise HostError(f"the image normalizer output is not a PNG: {path}")
    if len(png) > images.max_png_bytes:
        raise HostError(
            f"the normalized PNG is larger than {images.max_png_bytes} bytes: {path}"
        )
    images.logos.mkdir(parents=True, exist_ok=True)
    target = images.logos / path
    temporary = images.logos / f".{path}.{os.getpid()}.tmp"
    with temporary.open("wb") as file:
        file.write(png)
        file.flush()
        os.fsync(file.fileno())
    os.replace(temporary, target)
    return {
        "path": path,
        "source_sha256": source_sha256,
        "png_sha256": sha256_hex(png),
        "checked_at": utc_text(now),
        "failed_at": None,
        "error": None,
    }


def run_images(config: ChannelConfig, now: datetime) -> int:
    """Run the separate host image phase for each current channel release."""
    images = config.settings.images
    if images is None:
        raise HostError("the publish file has no [images] table")
    wanted = collect_wanted_logos(config)
    images.work.mkdir(parents=True, exist_ok=True)
    images.logos.mkdir(parents=True, exist_ok=True)
    logos_state: dict[str, Any] = {}
    failed = 0
    for path in sorted(wanted):
        try:
            logos_state[path] = normalize_logo(images, path, wanted[path], now)
        except HostError as error:
            failed += 1
            logos_state[path] = {
                "path": path,
                "source_sha256": None,
                "png_sha256": None,
                "checked_at": None,
                "failed_at": utc_text(now),
                "error": str(error),
            }
            log("logo_failed", path=path, error=str(error))
    for existing in images.logos.iterdir():
        if existing.name == "state.json":
            continue
        if existing.is_file() and (
            LOGO_PATH.match(existing.name) and existing.name not in wanted
        ):
            existing.unlink()
    images.work.mkdir(parents=True, exist_ok=True)
    write_json(
        images.work / "state.json",
        {"version": 1, "updated_at": utc_text(now), "logos": logos_state},
    )
    try:
        logos_relative = images.logos.relative_to(config.settings.out).as_posix()
    except ValueError:
        logos_relative = str(images.logos)
    config.settings.out.mkdir(parents=True, exist_ok=True)
    write_json(
        config.settings.out / "logos.json",
        {
            "version": 1,
            "updated_at": utc_text(now),
            "path": logos_relative,
            "files": {
                path: {
                    "png_sha256": state.get("png_sha256"),
                    "source_sha256": state.get("source_sha256"),
                    "failed": state.get("failed_at") is not None,
                }
                for path, state in sorted(logos_state.items())
            },
        },
    )
    log(
        "images_run",
        paths=len(wanted),
        failed=failed,
        logos=str(images.logos),
    )
    return EXIT_OK


def main(arguments: list[str] | None = None) -> int:
    """Run the host publish script."""
    parser = argparse.ArgumentParser(prog="publish_host")
    parser.add_argument(
        "command", choices=["fetch", "verify", "publish", "images", "prune", "run"]
    )
    parser.add_argument("--config", required=True)
    parser.add_argument("--now", default=None)
    parser.add_argument("--workers", type=int, default=None)
    args = parser.parse_args(arguments)
    try:
        config = load_config(Path(args.config))
        if args.workers is not None:
            if args.workers < 1 or args.workers > 64:
                raise HostError("workers must be from 1 to 64")
            config.settings.workers = args.workers
        now = parse_utc(args.now) if args.now else now_utc()
        if args.command in ("fetch", "run"):
            fetch_all(config, now)
        if args.command == "verify":
            verify_all(config, now)
        if args.command == "images":
            return run_images(config, now)
        if args.command == "prune":
            prune_cas(config)
            return EXIT_OK
        if args.command in ("publish", "run"):
            return publish_all(config, now)
        return EXIT_OK
    except HostError as error:
        print(f"publish_host: {error}", file=sys.stderr)
        return EXIT_INPUT


if __name__ == "__main__":
    raise SystemExit(main())
