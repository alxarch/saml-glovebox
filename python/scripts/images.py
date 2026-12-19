#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["httpx>=0.28,<1", "saml-glovebox"]
#
# [tool.uv.sources]
# saml-glovebox = { path = ".." }
# ///
"""Fetch and normalize logos into the logos artifact directory.

The script downloads or decodes each logo source to a local file, then normalizes that
local file with a configured command or a local-filesystem imgproxy. It has no publisher
key settings and does not change release manifests or signed descriptors.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import hmac
import json
import os
import shutil
import subprocess
import sys
import tomllib
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from saml_glovebox.publication import (
    LOGO_PATH_RE,
    HostError,
    LogoIndexEntry,
    LogosIndex,
    atomic_write_bytes,
    channel_names,
    log_event,
    now_utc,
    parse_logos_jsonl,
    parse_utc,
    pinned_request,
    read_json,
    require_int,
    sha256_hex,
    utc_text,
    write_json,
)

EXIT_OK = 0
EXIT_INPUT = 2
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


@dataclass
class CommandSpec:
    normalize: list[str]
    timeout_seconds: float


@dataclass
class ImgproxySpec:
    base_url: str
    local_root: str
    options: list[str]
    key: bytes | None
    salt: bytes | None
    timeout_seconds: float


@dataclass
class ImageSettings:
    backend: str
    work: Path
    logos: Path
    source_dir: str
    max_source_bytes: int
    max_png_bytes: int
    workers: int
    command: CommandSpec | None
    imgproxy: ImgproxySpec | None


@dataclass
class Settings:
    base: Path
    channels_path: Path
    out: Path
    images: ImageSettings


def load_config(path: Path) -> Settings:
    path = path.resolve()
    try:
        raw = tomllib.loads(path.read_text())
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise HostError(f"the image config cannot be read: {path}") from error
    settings_table = raw.get("settings")
    if not isinstance(settings_table, dict):
        raise HostError("the image config has no [settings] table")
    base = path.parent

    def settings_text(name: str) -> str:
        value = settings_table.get(name)
        if not isinstance(value, str) or not value:
            raise HostError(f"the image config has no {name}")
        return value

    out = (base / settings_text("out")).resolve()
    channels_path = (base / settings_text("channels")).resolve()
    table = raw.get("images")
    if not isinstance(table, dict):
        raise HostError("the image config has no [images] table")

    def path_value(name: str, default: Path) -> Path:
        value = table.get(name)
        if value is None:
            return default.resolve()
        if not isinstance(value, str) or not value:
            raise HostError(f"images.{name} is not a path")
        candidate = Path(value)
        return (candidate if candidate.is_absolute() else base / candidate).resolve()

    command_table = table.get("command")
    imgproxy_table = table.get("imgproxy")
    backend = table.get("backend")
    if backend is None:
        backend = "imgproxy" if isinstance(imgproxy_table, dict) else "command"
    if backend not in ("command", "imgproxy"):
        raise HostError(f"images.backend is not command or imgproxy: {backend}")

    command_spec: CommandSpec | None = None
    imgproxy_spec: ImgproxySpec | None = None
    if backend == "command":
        if not isinstance(command_table, dict):
            raise HostError("images.command is needed for the command backend")
        normalize = command_table.get("normalize")
        if (
            not isinstance(normalize, list)
            or not normalize
            or any(not isinstance(item, str) or not item for item in normalize)
        ):
            raise HostError("images.command.normalize is not a command array")
        if not any("{input}" in item for item in normalize) or not any(
            "{output}" in item for item in normalize
        ):
            raise HostError(
                "images.command.normalize needs the {input} and {output} paths"
            )
        command_spec = CommandSpec(
            normalize=[str(item) for item in normalize],
            timeout_seconds=float(command_table.get("timeout_seconds", 30)),
        )
    else:
        if not isinstance(imgproxy_table, dict):
            raise HostError("images.imgproxy is needed for the imgproxy backend")
        base_url = imgproxy_table.get("base_url")
        local_root = imgproxy_table.get("local_root")
        options = imgproxy_table.get("options")
        if not isinstance(base_url, str) or not base_url.startswith(
            ("http://", "https://")
        ):
            raise HostError("images.imgproxy.base_url is not an http or https URL")
        if not isinstance(local_root, str) or not local_root.startswith("/"):
            raise HostError("images.imgproxy.local_root must be an absolute path")
        if (
            not isinstance(options, list)
            or not options
            or any(not isinstance(item, str) or not item for item in options)
        ):
            raise HostError("images.imgproxy.options must be a non-empty array")

        def secret(name: str) -> bytes | None:
            value = imgproxy_table.get(name)
            if value is None or value == "":
                return None
            if not isinstance(value, str):
                raise HostError(f"images.imgproxy.{name} is not text")
            try:
                return bytes.fromhex(value)
            except ValueError as error:
                raise HostError(f"images.imgproxy.{name} is not hexadecimal") from error

        key, salt = secret("key"), secret("salt")
        if (key is None) != (salt is None):
            raise HostError("images.imgproxy needs both key and salt or neither")
        imgproxy_spec = ImgproxySpec(
            base_url=base_url.rstrip("/"),
            local_root=local_root.rstrip("/"),
            options=[str(item) for item in options],
            key=key,
            salt=salt,
            timeout_seconds=float(imgproxy_table.get("timeout_seconds", 10)),
        )
    images = ImageSettings(
        backend=backend,
        work=path_value("work", base / "images-work"),
        logos=path_value("logos", out / "logos"),
        source_dir=str(table.get("source_dir", "sources")),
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
        workers=require_int(settings_table.get("workers", 4), "workers", 1, 64),
        command=command_spec,
        imgproxy=imgproxy_spec,
    )
    return Settings(
        base=base,
        channels_path=channels_path,
        out=out,
        images=images,
    )


def collect_wanted_logos(settings: Settings, names: list[str]) -> dict[str, str]:
    index = read_json(settings.out / "channels.json")
    if index is None:
        raise HostError(f"cannot read channels.json: {settings.out / 'channels.json'}")
    channels = index.get("channels")
    if not isinstance(channels, dict):
        raise HostError("channels.json has no channels object")
    wanted: dict[str, str] = {}
    for name in names:
        entry = channels.get(name)
        if not isinstance(entry, dict):
            continue
        manifest_path = entry.get("manifest")
        if not isinstance(manifest_path, str):
            continue
        logos_path = settings.out / manifest_path / "logos.jsonl"
        if not logos_path.is_file():
            continue
        for logo_path, source in parse_logos_jsonl(logos_path):
            known = wanted.get(logo_path)
            if known is not None and known != source:
                raise HostError(f"a logo path has two sources: {logo_path}")
            wanted[logo_path] = source
    return wanted


def decode_data_url(source: str, max_bytes: int) -> bytes:
    header, separator, encoded = source[5:].partition(",")
    if (
        not source.startswith("data:")
        or not separator
        or not header.endswith(";base64")
    ):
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


async def fetch_logo_url(
    client: httpx.AsyncClient,
    url: str,
    etag: str | None,
    last_modified: str | None,
    max_bytes: int,
    max_redirects: int = 5,
) -> tuple[int, bytes | None, dict[str, str]]:
    headers = {"Accept": "image/*", "User-Agent": "saml-glovebox-images"}
    if etag:
        headers["If-None-Match"] = etag
    if last_modified:
        headers["If-Modified-Since"] = last_modified
    current = url
    for redirects in range(max_redirects + 1):
        # The name is resolved and checked here, and the client connects to that
        # address: it resolves no name by itself.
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
                        raise HostError(f"the logo redirect has no location: {current}")
                    if redirects >= max_redirects:
                        raise HostError(f"too many logo redirects: {url}")
                    current = urllib.parse.urljoin(current, location)
                    continue
                if response.status_code == 304:
                    returned = {
                        key.lower(): value for key, value in response.headers.items()
                    }
                    return 304, None, returned
                if response.status_code != 200:
                    raise HostError(
                        f"the logo download failed with status {response.status_code}: {current}"
                    )
                chunks: list[bytes] = []
                size = 0
                async for chunk in response.aiter_bytes():
                    size += len(chunk)
                    if size > max_bytes:
                        raise HostError(
                            f"the logo source is larger than {max_bytes} bytes"
                        )
                    chunks.append(chunk)
                returned = {
                    key.lower(): value for key, value in response.headers.items()
                }
                return 200, b"".join(chunks), returned
        except (httpx.TimeoutException, httpx.TransportError) as error:
            raise HostError(f"the logo download failed: {current}: {error}") from error
    raise HostError(f"too many logo redirects: {url}")


def png_is_valid(path: Path, sha256: str | None, max_bytes: int) -> bool:
    if sha256 is None or not path.is_file():
        return False
    try:
        data = path.read_bytes()
    except OSError:
        return False
    return (
        len(data) <= max_bytes
        and data.startswith(PNG_SIGNATURE)
        and sha256_hex(data) == sha256
    )


def imgproxy_url(spec: ImgproxySpec, logo_path: str) -> str:
    local_url = f"local://{spec.local_root}/{logo_path}"
    encoded = base64.urlsafe_b64encode(local_url.encode()).rstrip(b"=").decode()
    path = "/" + "/".join(spec.options) + "/" + encoded
    if spec.key is None or spec.salt is None:
        return spec.base_url + "/insecure" + path
    digest = hmac.new(spec.key, spec.salt + path.encode(), hashlib.sha256).digest()
    signature = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    return spec.base_url + "/" + signature + path


def normalize_command(
    settings: ImageSettings, logo_path: str, source_path: Path, output_path: Path
) -> bytes:
    assert settings.command is not None
    output_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        output_path.unlink()
    except FileNotFoundError:
        pass
    command = [
        argument.replace("{input}", str(source_path)).replace(
            "{output}", str(output_path)
        )
        for argument in settings.command.normalize
    ]
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=False,
            timeout=settings.command.timeout_seconds,
        )
    except subprocess.TimeoutExpired as error:
        raise HostError(f"the image normalizer timed out: {logo_path}") from error
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise HostError(
            f"the image normalizer failed with status {result.returncode}: {detail}"
        )
    try:
        data = output_path.read_bytes()
    except OSError as error:
        raise HostError(f"the image normalizer wrote no PNG: {output_path}") from error
    return data


async def normalize_imgproxy(
    settings: ImageSettings,
    client: httpx.AsyncClient,
    logo_path: str,
) -> bytes:
    assert settings.imgproxy is not None
    url = imgproxy_url(settings.imgproxy, logo_path)
    timeout = httpx.Timeout(
        connect=5.0,
        read=settings.imgproxy.timeout_seconds,
        write=5.0,
        pool=5.0,
    )
    try:
        async with client.stream("GET", url, timeout=timeout) as response:
            if response.status_code != 200:
                raise HostError(
                    f"imgproxy returned status {response.status_code} for {logo_path}"
                )
            chunks: list[bytes] = []
            size = 0
            async for chunk in response.aiter_bytes():
                size += len(chunk)
                if size > settings.max_png_bytes:
                    raise HostError(
                        f"the normalized PNG is larger than {settings.max_png_bytes} bytes: {logo_path}"
                    )
                chunks.append(chunk)
            return b"".join(chunks)
    except (httpx.TimeoutException, httpx.TransportError) as error:
        raise HostError(f"imgproxy failed for {logo_path}: {error}") from error


def check_png(settings: ImageSettings, logo_path: str, data: bytes) -> None:
    if not data.startswith(PNG_SIGNATURE):
        raise HostError(f"the normalized output is not a PNG: {logo_path}")
    if len(data) > settings.max_png_bytes:
        raise HostError(
            f"the normalized PNG is larger than {settings.max_png_bytes} bytes: {logo_path}"
        )


async def process_logo(
    settings: Settings,
    client: httpx.AsyncClient,
    logo_path: str,
    source: str,
    old_state: dict[str, Any],
    semaphore: asyncio.Semaphore,
) -> dict[str, Any]:
    images = settings.images
    source_rel = f"{images.source_dir}/{logo_path}"
    source_path = images.work / source_rel
    png_path = images.logos / logo_path
    png_work_path = images.work / "pngs" / logo_path
    previous_sha = (
        old_state.get("source_sha256") if isinstance(old_state, dict) else None
    )
    previous_png = old_state.get("png_sha256") if isinstance(old_state, dict) else None
    etag = old_state.get("etag") if isinstance(old_state, dict) else None
    last_modified = (
        old_state.get("last_modified") if isinstance(old_state, dict) else None
    )
    now = now_utc()

    async with semaphore:
        source_bytes: bytes | None = None
        headers: dict[str, str] = {}
        if source.startswith("data:"):
            source_bytes = decode_data_url(source, images.max_source_bytes)
            source_sha = sha256_hex(source_bytes)
            if previous_sha == source_sha and png_is_valid(
                png_path, previous_png, images.max_png_bytes
            ):
                return {
                    "path": logo_path,
                    "source_sha256": source_sha,
                    "png_sha256": previous_png,
                    "checked_at": utc_text(now),
                    "failed_at": None,
                    "error": None,
                }
            atomic_write_bytes(source_path, source_bytes)
        else:
            status, data, headers = await fetch_logo_url(
                client,
                source,
                etag if isinstance(etag, str) else None,
                last_modified if isinstance(last_modified, str) else None,
                images.max_source_bytes,
            )
            if status == 304:
                if (
                    isinstance(previous_sha, str)
                    and png_is_valid(png_path, previous_png, images.max_png_bytes)
                    and source_path.is_file()
                    and sha256_hex(source_path.read_bytes()) == previous_sha
                ):
                    state = {
                        "path": logo_path,
                        "source_sha256": previous_sha,
                        "png_sha256": previous_png,
                        "checked_at": utc_text(now),
                        "failed_at": None,
                        "error": None,
                    }
                    if isinstance(headers.get("etag"), str):
                        state["etag"] = headers["etag"]
                    if isinstance(headers.get("last-modified"), str):
                        state["last_modified"] = headers["last-modified"]
                    return state
                status, data, headers = await fetch_logo_url(
                    client, source, None, None, images.max_source_bytes
                )
            if status != 200 or data is None:
                raise HostError(f"unexpected logo reply status {status}: {source}")
            source_bytes = data
            source_sha = sha256_hex(source_bytes)
            if previous_sha == source_sha and png_is_valid(
                png_path, previous_png, images.max_png_bytes
            ):
                if not source_path.is_file():
                    atomic_write_bytes(source_path, source_bytes)
                state = {
                    "path": logo_path,
                    "source_sha256": source_sha,
                    "png_sha256": previous_png,
                    "checked_at": utc_text(now),
                    "failed_at": None,
                    "error": None,
                }
                if isinstance(headers.get("etag"), str):
                    state["etag"] = headers["etag"]
                if isinstance(headers.get("last-modified"), str):
                    state["last_modified"] = headers["last-modified"]
                return state
            atomic_write_bytes(source_path, source_bytes)

        assert source_bytes is not None
        source_sha = sha256_hex(source_bytes)
        if images.backend == "command":
            png = await asyncio.to_thread(
                normalize_command, images, logo_path, source_path, png_work_path
            )
        else:
            png = await normalize_imgproxy(images, client, logo_path)
        check_png(images, logo_path, png)
        atomic_write_bytes(png_path, png)
        state = {
            "path": logo_path,
            "source_sha256": source_sha,
            "png_sha256": sha256_hex(png),
            "checked_at": utc_text(now),
            "failed_at": None,
            "error": None,
        }
        if isinstance(headers.get("etag"), str):
            state["etag"] = headers["etag"]
        if isinstance(headers.get("last-modified"), str):
            state["last_modified"] = headers["last-modified"]
        return state


async def run_images_async(settings: Settings, names: list[str], now: datetime) -> int:
    images = settings.images
    wanted = collect_wanted_logos(settings, names)
    images.work.mkdir(parents=True, exist_ok=True)
    (images.work / images.source_dir).mkdir(parents=True, exist_ok=True)
    images.logos.mkdir(parents=True, exist_ok=True)
    old_raw = read_json(images.work / "state.json") or {}
    old_logos = old_raw.get("logos") if isinstance(old_raw.get("logos"), dict) else {}
    timeout = httpx.Timeout(
        connect=5.0,
        read=30.0,
        write=10.0,
        pool=5.0,
    )
    limits = httpx.Limits(
        max_connections=max(1, images.workers),
        max_keepalive_connections=max(1, images.workers),
    )
    semaphore = asyncio.Semaphore(images.workers)
    logos_state: dict[str, Any] = {}
    failed = 0
    async with httpx.AsyncClient(
        timeout=timeout, limits=limits, follow_redirects=False
    ) as client:

        async def one(path: str, source: str) -> tuple[str, dict[str, Any]]:
            try:
                return path, await process_logo(
                    settings,
                    client,
                    path,
                    source,
                    old_logos.get(path, {}),
                    semaphore,
                )
            except HostError as error:
                log_event("logo_failed", path=path, error=str(error))
                return path, {
                    "path": path,
                    "source_sha256": None,
                    "png_sha256": None,
                    "checked_at": None,
                    "failed_at": utc_text(now),
                    "error": str(error),
                }

        results = await asyncio.gather(
            *(one(path, source) for path, source in sorted(wanted.items()))
        )
    for path, state in results:
        logos_state[path] = state
        if state["failed_at"] is not None:
            failed += 1
    for existing in images.logos.iterdir():
        if existing.is_file() and LOGO_PATH_RE.match(existing.name):
            if existing.name not in wanted:
                existing.unlink()
    write_json(
        images.work / "state.json",
        {"version": 1, "updated_at": utc_text(now), "logos": logos_state},
    )
    try:
        logos_relative = images.logos.relative_to(settings.out).as_posix()
    except ValueError:
        logos_relative = str(images.logos)
    settings.out.mkdir(parents=True, exist_ok=True)
    write_json(
        settings.out / "logos.json",
        LogosIndex(
            version=1,
            updated_at=utc_text(now),
            path=logos_relative,
            files={
                path: LogoIndexEntry(
                    png_sha256=state.get("png_sha256"),
                    source_sha256=state.get("source_sha256"),
                    failed=state.get("failed_at") is not None,
                )
                for path, state in sorted(logos_state.items())
            },
        ),
    )
    log_event(
        "images_run",
        paths=len(wanted),
        failed=failed,
        logos=str(images.logos),
    )
    return EXIT_OK


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="images")
    parser.add_argument("command", choices=["images"])
    parser.add_argument("--config", required=True)
    parser.add_argument("--now", default=None)
    parser.add_argument("--workers", type=int, default=None)
    args = parser.parse_args(arguments)
    try:
        settings = load_config(Path(args.config))
        if args.workers is not None:
            if args.workers < 1 or args.workers > 64:
                raise HostError("workers must be from 1 to 64")
            settings.images.workers = args.workers
        now = parse_utc(args.now) if args.now else now_utc()
        names = channel_names(settings.channels_path)
        return asyncio.run(run_images_async(settings, names, now))
    except HostError as error:
        print(f"images: {error}", file=sys.stderr)
        return EXIT_INPUT


if __name__ == "__main__":
    raise SystemExit(main())
