#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["httpx>=0.28,<1", "saml-glovebox"]
#
# [tool.uv.sources]
# saml-glovebox = { path = ".." }
# ///
"""Fetch feeds and verify them with keyless feed mode processes.

This script has no publisher key settings. It writes the download cache and the
content-addressed feed bundles. It does not write releases or logos. The feed sources
with their pinned certificates are settings of the feed processes, and each feed body has
its own process: no state of one feed is there for the next. A request names a source by its URL and a body by its name inside the download cache, and has no trust
data.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import tempfile
import tomllib
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import httpx

from saml_glovebox.publication import (
    ChannelConfig,
    HostError,
    PublishError,
    RpcClient,
    Source,
    VerifiedBody,
    atomic_write_bytes,
    certificate_sha256_pem,
    feed_bundle,
    feed_usable,
    load_channels,
    load_verified_bundle,
    log_event,
    now_utc,
    parse_utc,
    pinned_request,
    read_json,
    report_skipped,
    require_int,
    sha256_hex,
    source_directory,
    usable_bodies,
    utc_text,
    verify_document_matches,
    verify_key_for,
    write_json,
)

EXIT_OK = 0
# One source at least was not downloaded or not verified. The other sources are prepared.
EXIT_FAILED = 1
EXIT_INPUT = 2
MAX_BODY_BYTES = 160 * 1024 * 1024


@dataclass
class HttpSettings:
    connect_timeout: float = 5.0
    read_timeout: float = 30.0
    write_timeout: float = 10.0
    pool_timeout: float = 5.0
    max_redirects: int = 5
    retries: int = 2


@dataclass
class Settings:
    base: Path
    channels_path: Path
    downloads: Path
    cas: Path
    workers: int
    glovebox: list[str]
    http: HttpSettings


def load_config(path: Path) -> tuple[Settings, ChannelConfig]:
    path = path.resolve()
    try:
        raw = tomllib.loads(path.read_text())
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise HostError(f"the prepare config cannot be read: {path}") from error
    table = raw.get("settings")
    if not isinstance(table, dict):
        raise HostError("the prepare config has no [settings] table")
    base = path.parent

    def text(name: str) -> str:
        value = table.get(name)
        if not isinstance(value, str) or not value:
            raise HostError(f"the prepare config has no {name}")
        return value

    http_table = raw.get("http", {})
    if not isinstance(http_table, dict):
        raise HostError("the [http] value is not a table")

    def seconds(name: str, default: float) -> float:
        value = http_table.get(name, default)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
            raise HostError(f"http.{name} is not a positive number")
        return float(value)

    command = table.get("glovebox", ["saml-glovebox"])
    if (
        not isinstance(command, list)
        or not command
        or any(not isinstance(item, str) or not item for item in command)
    ):
        raise HostError("glovebox is not a command array")
    http = HttpSettings(
        connect_timeout=seconds("connect_timeout_seconds", 5.0),
        read_timeout=seconds("read_timeout_seconds", 30.0),
        write_timeout=seconds("write_timeout_seconds", 10.0),
        pool_timeout=seconds("pool_timeout_seconds", 5.0),
        max_redirects=require_int(
            http_table.get("max_redirects", 5), "http.max_redirects", 0, 10
        ),
        retries=require_int(http_table.get("retries", 2), "http.retries", 0, 5),
    )
    settings = Settings(
        base=base,
        channels_path=(base / text("channels")).resolve(),
        downloads=(base / text("downloads")).resolve(),
        cas=(base / text("cas")).resolve(),
        workers=require_int(table.get("workers", 4), "workers", 1, 64),
        glovebox=[str(item) for item in command],
        http=http,
    )
    channels = load_channels(settings.channels_path)
    return settings, channels


def confirm_body(bodies: Path, body_hash: str, now: datetime) -> None:
    path = bodies / f"{body_hash}.json"
    meta = read_json(path) or {}
    meta["confirmed_at"] = utc_text(now)
    meta.setdefault("fetched_at", utc_text(now))
    body = bodies / f"{body_hash}.xml"
    if "size" not in meta and body.exists():
        meta["size"] = body.stat().st_size
    write_json(path, meta)


def read_local_file(url: str, max_bytes: int) -> tuple[int, bytes, dict[str, str]]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "file":
        raise HostError(f"the URL is not a file URL: {url}")
    path = Path(urllib.parse.unquote(parsed.path))
    if not path.is_file():
        raise HostError(f"the file source does not exist: {path}")
    if path.stat().st_size > max_bytes:
        raise HostError(f"the body is larger than {max_bytes} bytes")
    return 200, path.read_bytes(), {}


async def fetch_http(
    client: httpx.AsyncClient,
    settings: Settings,
    url: str,
    etag: str | None,
    last_modified: str | None,
) -> tuple[int, bytes | None, dict[str, str]]:
    headers = {
        "Accept": "application/samlmetadata+xml, application/xml;q=0.9",
        "User-Agent": "saml-glovebox-prepare",
    }
    if etag:
        headers["If-None-Match"] = etag
    if last_modified:
        headers["If-Modified-Since"] = last_modified
    current = url
    for redirects in range(settings.http.max_redirects + 1):
        retry = 0
        while True:
            # The name is resolved and checked here, one time for each try, and the
            # client connects to that address: it resolves no name by itself.
            pinned = pinned_request(current)
            try:
                async with client.stream(
                    "GET",
                    pinned.url,
                    headers={**headers, **pinned.headers},
                    extensions=pinned.extensions,
                ) as response:
                    if response.status_code in (301, 302, 303, 307, 308):
                        location = response.headers.get("location")
                        if not location:
                            raise HostError(f"the redirect has no location: {current}")
                        if redirects >= settings.http.max_redirects:
                            raise HostError(f"too many redirects: {url}")
                        current = urllib.parse.urljoin(current, location)
                        break
                    if response.status_code == 304:
                        returned = {
                            key.lower(): value
                            for key, value in response.headers.items()
                        }
                        return 304, None, returned
                    if response.status_code != 200:
                        raise HostError(
                            f"HTTP status {response.status_code}: {current}"
                        )
                    chunks: list[bytes] = []
                    size = 0
                    async for chunk in response.aiter_bytes():
                        size += len(chunk)
                        if size > MAX_BODY_BYTES:
                            raise HostError(
                                f"the body is larger than {MAX_BODY_BYTES} bytes"
                            )
                        chunks.append(chunk)
                    returned = {
                        key.lower(): value for key, value in response.headers.items()
                    }
                    return 200, b"".join(chunks), returned
            except (httpx.TimeoutException, httpx.TransportError) as error:
                retry += 1
                if retry > settings.http.retries:
                    raise HostError(
                        f"the download failed: {current}: {error}"
                    ) from error
                await asyncio.sleep(0.2 * (2 ** (retry - 1)))
        # Continue with the new redirect URL.
    raise HostError(f"too many redirects: {url}")


async def fetch_source(
    settings: Settings,
    source: Source,
    now: datetime,
    client: httpx.AsyncClient,
) -> bool:
    """Downloads one source. Returns False, with a log line, if it was not downloaded."""
    directory = source_directory(settings.downloads, source.url)
    bodies = directory / "bodies"
    bodies.mkdir(parents=True, exist_ok=True)
    write_json(directory / "source.json", {"url": source.url})
    latest_path = directory / "latest.json"
    latest = read_json(latest_path) or {}
    try:
        if source.url.startswith("file://"):
            status, data, headers = read_local_file(source.url, MAX_BODY_BYTES)
        else:
            status, data, headers = await fetch_http(
                client,
                settings,
                source.url,
                latest.get("etag") if isinstance(latest.get("etag"), str) else None,
                (
                    latest.get("last_modified")
                    if isinstance(latest.get("last_modified"), str)
                    else None
                ),
            )
        if status == 304:
            body_hash = str(latest.get("body", ""))
            if len(body_hash) != 64:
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
                atomic_write_bytes(body_path, data)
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
        log_event("feed_fetched", url=source.url, outcome=outcome, body=body_hash)
        return True
    except HostError as error:
        log_event(
            "feed_download_failed", level="error", url=source.url, error=str(error)
        )
        return False


async def fetch_all(settings: Settings, channels: ChannelConfig, now: datetime) -> int:
    """Downloads each source. Returns the number of sources that were not downloaded."""
    settings.downloads.mkdir(parents=True, exist_ok=True)
    timeout = httpx.Timeout(
        connect=settings.http.connect_timeout,
        read=settings.http.read_timeout,
        write=settings.http.write_timeout,
        pool=settings.http.pool_timeout,
    )
    limits = httpx.Limits(
        max_connections=max(1, settings.workers),
        max_keepalive_connections=max(1, settings.workers),
    )
    semaphore = asyncio.Semaphore(settings.workers)
    async with httpx.AsyncClient(
        timeout=timeout, limits=limits, follow_redirects=False
    ) as client:

        async def one(source: Source) -> bool:
            async with semaphore:
                return await fetch_source(settings, source, now, client)

        done = await asyncio.gather(*(one(source) for source in channels.sources()))
    return sum(1 for ok in done if not ok)


def write_feed_settings(
    settings: Settings, sources: list[Source], directory: Path
) -> Path:
    """Writes the settings file of the feed mode: the sources by URL, each with the
    SHA-256 fingerprint of its pinned certificates and the name of the PEM file of each
    one in `directory`. The file names no folder: feed_command gives `directory`, the
    download cache and the CAS as options."""
    table: dict[str, Any] = {}
    for index, source in enumerate(sources):
        entry: dict[str, Any] = {
            "mode": source.trust,
            "require_valid_until": source.require_valid_until,
        }
        if source.trust == "signature":
            pinned = []
            for number, text in enumerate(source.certificates):
                name = f"source-{index}-{number}.pem"
                (directory / name).write_text(text)
                pinned.append({"sha256": certificate_sha256_pem(text), "path": name})
            entry["certificates"] = pinned
        table[source.url] = entry
    path = directory / "feed-settings.json"
    path.write_text(json.dumps({"mode": "feed", "feed": {"sources": table}}))
    return path


def feed_command(settings: Settings, settings_file: Path) -> list[str]:
    """The command of a feed process. Each folder is an option: the certificate folder
    is the folder of the settings file (write_feed_settings)."""
    return [
        *settings.glovebox,
        "feed",
        "jsonrpc",
        "--settings",
        str(settings_file),
        "--feed-input-dir",
        str(settings.downloads),
        "--store-dir",
        str(settings.cas),
        "--feed-certificates-dir",
        str(settings_file.parent),
    ]


def verify_body(
    settings: Settings,
    source: Source,
    body_hash: str,
    body_path: Path,
    now: datetime,
    command: list[str],
) -> tuple[bool, Path]:
    verify_key = verify_key_for(source)
    target = settings.cas / feed_bundle(body_hash, verify_key)
    if (target / "verified.json").is_file():
        log_event("already_verified", url=source.url, body=body_hash)
        return True, target
    # The request names the source and the body inside the input folder of the process.
    params = {
        "version": 1,
        "url": source.url,
        "input": body_path.resolve().relative_to(settings.downloads).as_posix(),
    }
    try:
        with RpcClient(command) as client:
            result = client.call("feed.verify", params)
    except PublishError as error:
        data = error.data if isinstance(error.data, dict) else {}
        log_event(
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
    log_event("body_verified", url=source.url, body=body_hash, out=out)
    return True, target


def verify_source(
    settings: Settings, source: Source, now: datetime, command: list[str]
) -> VerifiedBody | None:
    for index, candidate in enumerate(usable_bodies(settings.downloads, source, now)):
        verified, _ = verify_body(
            settings,
            source,
            candidate["sha256"],
            candidate["path"],
            now,
            command,
        )
        if not verified:
            continue
        try:
            loaded = load_verified_bundle(
                settings.cas,
                source,
                candidate["sha256"],
                candidate["confirmed_at"],
            )
        except HostError as error:
            log_event(
                "verified_bundle_invalid",
                url=source.url,
                body=candidate["sha256"],
                error=str(error),
            )
            continue
        if not verify_document_matches(loaded.verified, source):
            continue
        if not feed_usable(loaded, source, now):
            log_event(
                "feed_not_usable",
                url=source.url,
                body=candidate["sha256"],
                reason="time policy",
            )
            continue
        loaded.newest = index == 0
        if index != 0:
            log_event(
                "older_body",
                url=source.url,
                body=candidate["sha256"],
                confirmed_at=utc_text(candidate["confirmed_at"]),
            )
        # The publisher decides what it does for a skipped entity: the log has each one.
        report_skipped(loaded)
        return loaded
    log_event("feed_not_verified", level="error", url=source.url)
    return None


def verify_all(
    settings: Settings, channels: ChannelConfig, now: datetime
) -> dict[str, VerifiedBody]:
    settings.cas.mkdir(parents=True, exist_ok=True)
    settings.downloads.mkdir(parents=True, exist_ok=True)
    sources = channels.sources()
    if not sources:
        return {}
    size = max(1, min(settings.workers, len(sources)))
    results: dict[str, VerifiedBody] = {}
    with tempfile.TemporaryDirectory(prefix="prepare-") as directory:
        settings_file = write_feed_settings(settings, sources, Path(directory))
        command = feed_command(settings, settings_file)

        def one(source: Source) -> tuple[str, VerifiedBody | None]:
            # A process that stops, or that gives no reply in time, is the failure of
            # this source only.
            try:
                return source.url, verify_source(settings, source, now, command)
            except HostError as error:
                log_event(
                    "feed_verify_failed",
                    level="error",
                    url=source.url,
                    error=str(error),
                )
                return source.url, None

        with ThreadPoolExecutor(max_workers=size) as executor:
            for url, body in executor.map(one, sources):
                if body is not None:
                    results[url] = body
    return results


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="prepare")
    parser.add_argument("command", choices=["fetch", "verify", "prepare"])
    parser.add_argument("--config", required=True)
    parser.add_argument("--now", default=None)
    parser.add_argument("--workers", type=int, default=None)
    args = parser.parse_args(arguments)
    try:
        settings, channels = load_config(Path(args.config))
        if args.workers is not None:
            if args.workers < 1 or args.workers > 64:
                raise HostError("workers must be from 1 to 64")
            settings.workers = args.workers
        now = parse_utc(args.now) if args.now else now_utc()
        not_fetched = 0
        not_verified = 0
        if args.command in ("fetch", "prepare"):
            not_fetched = asyncio.run(fetch_all(settings, channels, now))
        if args.command in ("verify", "prepare"):
            verified = verify_all(settings, channels, now)
            not_verified = len(channels.sources()) - len(verified)
        if not_fetched or not_verified:
            # The sources that are prepared stay usable. The status says that the run is
            # not complete: a feed that is down must not look like a success.
            log_event(
                "prepare_incomplete",
                level="error",
                not_fetched=not_fetched,
                not_verified=not_verified,
            )
            return EXIT_FAILED
        return EXIT_OK
    except HostError as error:
        print(f"prepare: {error}", file=sys.stderr)
        return EXIT_INPUT


if __name__ == "__main__":
    raise SystemExit(main())
