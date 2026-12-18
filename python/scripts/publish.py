#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["saml-glovebox"]
#
# [tool.uv.sources]
# saml-glovebox = { path = ".." }
# ///
"""Sign verified descriptors and write immutable channel releases.

This script has the publisher key settings. It has no network client and it does not
fetch or verify feeds. It reads verified bundles from the CAS and writes release files
under the configured out directory. The publisher key, the CAS and the publisher policy
(mdrpi_publisher, the assets base URL of a channel and valid_for_seconds) are settings
of the publish processes: one pool for each assets base URL. A request names a
descriptor of the CAS by its content address and gives the time of the run; the key and
the conformance claims give the signature method.
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import json
import os
import shutil
import sys
import tomllib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from saml_glovebox.publication import (
    Channel,
    ChannelConfig,
    ChannelIndexEntry,
    ChannelsIndex,
    DescriptorLine,
    HostError,
    Manifest,
    ManifestLogos,
    ManifestSource,
    PublishedLogo,
    RpcPool,
    SignatureSidecar,
    Source,
    VerifiedBody,
    VerifiedFile,
    certificate_sha256_pem,
    feed_usable,
    load_channels,
    load_verified_bundle,
    log_event,
    now_utc,
    parse_logos_jsonl,
    parse_utc,
    read_json,
    read_jsonl,
    report_skipped,
    require_int,
    sha1_hex,
    sha256_hex,
    usable_bodies,
    utc_text,
    verify_document_matches,
    verify_key_for,
    write_json,
)

EXIT_OK = 0
EXIT_INPUT = 2
RULES_VERSION = 1


@dataclass
class Settings:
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
    mdrpi_publisher: str | None
    glovebox: list[str]


def load_config(path: Path) -> tuple[Settings, ChannelConfig]:
    path = path.resolve()
    try:
        raw = tomllib.loads(path.read_text())
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise HostError(f"the publish config cannot be read: {path}") from error
    table = raw.get("settings")
    if not isinstance(table, dict):
        raise HostError("the publish config has no [settings] table")
    base = path.parent

    def text(name: str) -> str:
        value = table.get(name)
        if not isinstance(value, str) or not value:
            raise HostError(f"the publish config has no {name}")
        return value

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
    if "signature_method" in table:
        # The table of SPECIFICATION.md, section 13.4.3, gives the method: the type of
        # the publisher key and the conformance claims of the descriptor.
        raise HostError(
            "signature_method is not a setting: the key and the profile give the method"
        )
    settings = Settings(
        base=base,
        channels_path=(base / text("channels")).resolve(),
        downloads=(base / text("downloads")).resolve(),
        cas=(base / text("cas")).resolve(),
        out=(base / text("out")).resolve(),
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
        mdrpi_publisher=publisher,
        glovebox=[str(item) for item in command],
    )
    if settings.republish_before_seconds >= settings.valid_for_seconds:
        raise HostError(
            "republish_before_seconds is not smaller than valid_for_seconds"
        )
    channels = load_channels(settings.channels_path)
    return settings, channels


def publish_command(settings: Settings, assets_base_url: str | None) -> list[str]:
    """The command of a publish process with the publisher policy of a channel."""
    command = [
        *settings.glovebox,
        "publish",
        "jsonrpc",
        "--publisher-key",
        str(settings.key.resolve()),
        "--publisher-certificate",
        str(settings.certificate.resolve()),
        "--store-dir",
        str(settings.cas.resolve()),
        "--publish-max-validity-seconds",
        str(settings.valid_for_seconds),
    ]
    if settings.mdrpi_publisher is not None:
        command.extend(["--mdrpi-publisher", settings.mdrpi_publisher])
    if assets_base_url is not None:
        command.extend(["--assets-base-url", assets_base_url])
    return command


def load_verified_all(
    settings: Settings, channels: ChannelConfig, now: datetime
) -> dict[str, VerifiedBody]:
    results: dict[str, VerifiedBody] = {}
    for source in channels.sources():
        verify_key = verify_key_for(source)
        loaded_body: VerifiedBody | None = None
        for index, candidate in enumerate(
            usable_bodies(settings.downloads, source, now)
        ):
            directory = settings.cas / "feeds" / candidate["sha256"] / verify_key
            if not (directory / "verified.json").is_file():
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
            if loaded.verified.url != source.url:
                continue
            if loaded.verified.body_sha256 != candidate["sha256"]:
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
            loaded_body = loaded
            break
        if loaded_body is None:
            log_event("feed_not_verified", url=source.url)
        else:
            results[source.url] = loaded_body
    return results


@dataclass
class Selected:
    entity_id: str
    descriptor_hash: str
    descriptor: DescriptorLine
    source_index: int
    body: VerifiedBody


def select_descriptors(
    channel: Channel, verified: dict[str, VerifiedBody], now: datetime
) -> tuple[dict[str, Selected] | None, dict[str, int]]:
    best: dict[str, Selected] = {}
    skipped: dict[str, int] = {}

    def skip(reason: str) -> None:
        skipped[reason] = skipped.get(reason, 0) + 1

    for index, channel_source in enumerate(channel.sources):
        body = verified.get(channel_source.url)
        if body is None:
            log_event(
                "channel_not_published",
                channel=channel.name,
                url=channel_source.url,
                reason="the source has no verified body",
            )
            return None, skipped
        omit = set(channel_source.omit)
        for descriptor in body.descriptors:
            if descriptor.entity_id in omit:
                skip("omit")
                continue
            if not descriptor.roles or not any(
                role in ("idp", "sp") for role in descriptor.roles
            ):
                skip("no_role")
                continue
            if (
                descriptor.valid_until is not None
                and parse_utc(descriptor.valid_until) <= now
            ):
                skip("expired")
                continue
            offer = Selected(
                descriptor.entity_id,
                descriptor.sha256,
                descriptor,
                index,
                body,
            )
            current = best.get(descriptor.entity_id)
            if current is None:
                best[descriptor.entity_id] = offer
                continue
            current_source = channel.sources[current.source_index]
            if channel_source.priority > current_source.priority:
                best[descriptor.entity_id] = offer
            elif (
                channel_source.priority == current_source.priority
                and descriptor.sha256 < current.descriptor_hash
            ):
                best[descriptor.entity_id] = offer
    return best, skipped


@dataclass
class Carried:
    """An entity with the signed descriptor of the previous release of the channel."""

    entity_id: str
    descriptor_hash: str
    source_index: int
    sidecar: SignatureSidecar
    signed: bytes
    out: str


def previous_entity(
    settings: Settings,
    channel: Channel,
    previous: Manifest | None,
    entity_id: str,
    url: str,
    now: datetime,
) -> Carried | str:
    """The signed descriptor of an entity in the previous release of the channel, or the
    reason that the release has none to publish again. The file is not signed again: it
    keeps its validUntil, so an entity is carried for the signed validity at most."""
    if previous is None:
        return "the channel has no previous release"
    release = settings.out / channel.name / "manifests" / previous.manifest_id
    try:
        lines = read_jsonl(release / "entities.jsonl")
    except HostError:
        return "the previous release has no entities.jsonl"
    line = next(
        (
            item
            for item in lines
            if isinstance(item, list) and len(item) == 6 and item[0] == entity_id
        ),
        None,
    )
    if line is None:
        return "the previous release does not have the entity"
    _, source_index, descriptor_hash, valid_until, _, _ = line
    sources = previous.sources
    if (
        not isinstance(source_index, int)
        or not 0 <= source_index < len(sources)
        or sources[source_index].url != url
    ):
        return "the previous release has the entity from a different source"
    outs = [
        out
        for out in previous.signatures
        if out.startswith(f"signatures/{descriptor_hash}/")
    ]
    if len(outs) != 1:
        return "the previous release does not name the signature of the entity"
    try:
        sidecar = SignatureSidecar.model_validate(
            read_json(settings.cas / outs[0] / "result.json")
        )
        signed = (release / "entities" / f"{sha1_hex(entity_id)}.xml").read_bytes()
    except (OSError, ValueError):
        return "the signed descriptor of the previous release cannot be read"
    if (
        sha256_hex(signed) != sidecar.signed_sha256
        or sidecar.valid_until != valid_until
    ):
        return "the signed descriptor of the previous release is not the signed one"
    if parse_utc(sidecar.valid_until) <= now:
        return "the signed descriptor of the previous release is expired"
    return Carried(entity_id, descriptor_hash, 0, sidecar, signed, outs[0])


def carry_over(
    settings: Settings,
    channel: Channel,
    selected: dict[str, Selected],
    verified: dict[str, VerifiedBody],
    now: datetime,
) -> dict[str, Carried]:
    """The entities that feed.verify skipped for a fault and that keep their signed
    descriptor of the previous release (`on_skipped = "fallback"` of the source).

    The feed did not remove such an entity: its new descriptor has a fault. Each one gets
    a log line with the decision: `entity_carried` or `entity_dropped`.
    """
    carried: dict[str, Carried] = {}
    previous = current_manifest(settings, channel)
    for index, channel_source in enumerate(channel.sources):
        body = verified.get(channel_source.url)
        if body is None:
            continue
        for line in report_skipped(body):
            entity_id = line.entity_id
            if (
                entity_id is None
                or entity_id in selected
                or entity_id in carried
                or entity_id in channel_source.omit
            ):
                continue
            found: Carried | str = "on_skipped of the source is drop"
            if channel_source.on_skipped == "fallback":
                found = previous_entity(
                    settings, channel, previous, entity_id, channel_source.url, now
                )
            if isinstance(found, str):
                log_event(
                    "entity_dropped",
                    channel=channel.name,
                    url=channel_source.url,
                    entity_id=entity_id,
                    reason=found,
                )
                continue
            found.source_index = index
            carried[entity_id] = found
            log_event(
                "entity_carried",
                channel=channel.name,
                url=channel_source.url,
                entity_id=entity_id,
                valid_until=found.sidecar.valid_until,
            )
    return carried


def selection_digest(selected: dict[str, Selected], carried: dict[str, Carried]) -> str:
    hashes = {entity_id: item.descriptor_hash for entity_id, item in selected.items()}
    hashes.update(
        {entity_id: item.descriptor_hash for entity_id, item in carried.items()}
    )
    lines = [f"{entity_id}\t{hashes[entity_id]}\n" for entity_id in sorted(hashes)]
    return sha256_hex("".join(lines).encode())


def compact_time(moment: datetime) -> str:
    return utc_text(moment).replace("-", "").replace(":", "")


def inputs_key(settings: Settings) -> tuple[str, dict[str, Any]]:
    cert_sha = certificate_sha256_pem(settings.certificate.read_text())
    publisher = settings.mdrpi_publisher or ""
    text = f"{cert_sha}\n{publisher}\n{RULES_VERSION}"
    return (
        sha256_hex(text.encode())[:16],
        {
            "certificate_sha256": cert_sha,
            "mdrpi_publisher": settings.mdrpi_publisher,
            "rules_version": RULES_VERSION,
        },
    )


def sign_selected(
    settings: Settings,
    channel: Channel,
    selected: Selected,
    manifest_id: str,
    now: datetime,
    pool: RpcPool,
) -> tuple[SignatureSidecar, bytes, str]:
    descriptor_path = (
        selected.body.directory / "descriptors" / f"{selected.descriptor_hash}.xml"
    )
    if not descriptor_path.is_file():
        raise HostError(f"the descriptor file does not exist: {descriptor_path}")
    # The descriptor of the CAS by its content address: the bundle of its body for the
    # trust of its source. The process takes the feed publication from verified.json.
    params: dict[str, Any] = {
        "version": 1,
        "body_sha256": selected.body.body_sha256,
        "verify_key": verify_key_for(selected.body.source),
        "descriptor_sha256": selected.descriptor_hash,
        "now": utc_text(now),
    }
    if settings.mdrpi_publisher is not None:
        params["publication_id"] = manifest_id
        params["creation_instant"] = utc_text(now)
    summary = pool.call("descriptor.sign", params)
    out = summary.get("out")
    if not isinstance(out, str):
        raise HostError(
            f"descriptor.sign returned no out path for {selected.entity_id}"
        )
    bundle = settings.cas / out
    sidecar_raw = read_json(bundle / "result.json")
    if sidecar_raw is None:
        raise HostError(f"descriptor.sign wrote no result for {selected.entity_id}")
    try:
        sidecar = SignatureSidecar.model_validate(sidecar_raw)
    except Exception as error:
        raise HostError(
            f"descriptor.sign wrote an invalid result for {selected.entity_id}: {error}"
        ) from error
    try:
        signed = (bundle / "signed.xml").read_bytes()
    except OSError as error:
        raise HostError(
            f"descriptor.sign wrote no signed.xml for {selected.entity_id}"
        ) from error
    return sidecar, signed, out


def current_manifest(settings: Settings, channel: Channel) -> Manifest | None:
    raw = read_json(settings.out / channel.name / "current" / "manifest.json")
    if raw is None:
        return None
    try:
        return Manifest.model_validate(raw)
    except Exception:
        return None


def channel_is_current(
    settings: Settings,
    channel: Channel,
    selected: dict[str, Selected],
    carried: dict[str, Carried],
    verified: dict[str, VerifiedBody],
    manifest: Manifest,
    signing_inputs: dict[str, Any],
    now: datetime,
) -> bool:
    renew_at = now + timedelta(seconds=settings.republish_before_seconds)
    if manifest.digest != selection_digest(selected, carried):
        return False
    if manifest.signing_inputs != signing_inputs:
        return False
    if channel.assets_base_url is None:
        if manifest.logos is not None:
            return False
    elif manifest.logos is None or manifest.logos.base_url != channel.assets_base_url:
        return False
    if parse_utc(manifest.valid_until) <= renew_at:
        return False
    if len(manifest.sources) != len(channel.sources):
        return False
    for index, channel_source in enumerate(channel.sources):
        body = verified.get(channel_source.url)
        entry = manifest.sources[index]
        if body is None:
            return False
        if entry.url != channel_source.url or entry.body_sha256 != body.body_sha256:
            return False
        if (
            body.confirmed_at + timedelta(seconds=body.source.max_stale_seconds)
            <= renew_at
        ):
            return False
        if (
            body.verified.feed_valid_until is not None
            and parse_utc(body.verified.feed_valid_until) <= renew_at
        ):
            return False
    entities = settings.out / channel.name / "current" / "entities"
    try:
        xml_files = sum(1 for item in entities.iterdir() if item.suffix == ".xml")
        json_files = sum(1 for item in entities.iterdir() if item.suffix == ".json")
    except OSError:
        return False
    return xml_files == json_files == len(selected) + len(carried)


def clean_manifests(settings: Settings, channel: Channel, current_id: str) -> None:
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
    remove = names[:-keep_other] if keep_other else names
    for name in remove:
        shutil.rmtree(manifests / name, ignore_errors=True)
        log_event("manifest_removed", channel=channel.name, manifest=name)


def write_release(
    settings: Settings,
    channel: Channel,
    selected: dict[str, Selected],
    carried: dict[str, Carried],
    skipped: dict[str, int],
    verified_bodies: dict[str, VerifiedBody],
    now: datetime,
    pool: RpcPool,
) -> bool:
    key, signing_inputs = inputs_key(settings)
    digest = selection_digest(selected, carried)
    current = current_manifest(settings, channel)
    if current is not None and channel_is_current(
        settings,
        channel,
        selected,
        carried,
        verified_bodies,
        current,
        signing_inputs,
        now,
    ):
        log_event("channel_current", channel=channel.name, manifest=current.manifest_id)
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
    manifest_sources: list[ManifestSource] = []
    for channel_source in channel.sources:
        body = verified_bodies[channel_source.url]
        manifest_sources.append(
            ManifestSource(
                url=body.source.url,
                body_sha256=body.body_sha256,
                confirmed_at=utc_text(body.confirmed_at),
                newest=body.newest,
                feed_valid_until=body.verified.feed_valid_until,
                publication=body.verified.publication,
                out=body.out,
            )
        )
    manifest_valid = now + timedelta(seconds=settings.valid_for_seconds)
    logos: dict[str, str] = {}
    logos_key = (
        sha256_hex(channel.assets_base_url.encode())[:16]
        if channel.assets_base_url is not None
        else None
    )
    entity_ids = sorted(selected)

    def sign_one(entity_id: str) -> tuple[SignatureSidecar, bytes, str]:
        return sign_selected(
            settings, channel, selected[entity_id], manifest_id, now, pool
        )

    with ThreadPoolExecutor(max_workers=settings.workers) as executor:
        results = list(executor.map(sign_one, entity_ids))
    signatures: list[str] = []
    # A new signature for each selected descriptor, and the signed file of the previous
    # release, as it is, for each carried entity.
    written: dict[str, tuple[int, str, SignatureSidecar, bytes, str]] = {}
    for entity_id, (sidecar, signed, out) in zip(entity_ids, results):
        item = selected[entity_id]
        written[entity_id] = (
            item.source_index,
            item.descriptor_hash,
            sidecar,
            signed,
            out,
        )
        manifest_valid = min(manifest_valid, parse_utc(sidecar.valid_until))
    for entity_id, kept in carried.items():
        written[entity_id] = (
            kept.source_index,
            kept.descriptor_hash,
            kept.sidecar,
            kept.signed,
            kept.out,
        )
    for entity_id in sorted(written):
        source_index, descriptor_hash, sidecar, signed, out = written[entity_id]
        signatures.append(out)
        name = sha1_hex(entity_id)
        (entities_dir / f"{name}.xml").write_bytes(signed)
        write_json(entities_dir / f"{name}.json", sidecar.facts)
        has_logo = False
        for logo in sidecar.logos:
            logos[logo.path] = logo.text
            has_logo = True
        entity_lines.append(
            [
                entity_id,
                source_index,
                descriptor_hash,
                sidecar.valid_until,
                (
                    sidecar.removed_publication.model_dump(mode="json")
                    if sidecar.removed_publication is not None
                    else None
                ),
                logos_key if channel.assets_base_url is not None and has_logo else None,
            ]
        )
    from saml_glovebox.publication import write_jsonl, write_logos_jsonl

    write_jsonl(temporary / "entities.jsonl", entity_lines)
    write_logos_jsonl(temporary / "logos.jsonl", logos)
    manifest = Manifest(
        channel=channel.name,
        manifest_id=manifest_id,
        published_at=utc_text(now),
        digest=digest,
        valid_until=utc_text(manifest_valid),
        signing_inputs=signing_inputs,
        sources=manifest_sources,
        entities=len(entity_lines),
        skipped=skipped,
        signatures=sorted(set(signatures)),
        logos=(
            ManifestLogos(base_url=channel.assets_base_url, count=len(logos))
            if channel.assets_base_url is not None
            else None
        ),
        carried=sorted(carried),
    )
    write_json(temporary / "manifest.json", manifest)
    final = manifests / manifest_id
    final.parent.mkdir(parents=True, exist_ok=True)
    os.replace(temporary, final)
    link_temporary = settings.out / channel.name / ".current.tmp"
    try:
        link_temporary.unlink()
    except FileNotFoundError:
        pass
    link_temporary.symlink_to(f"manifests/{manifest_id}")
    os.replace(link_temporary, settings.out / channel.name / "current")
    clean_manifests(settings, channel, manifest_id)
    log_event(
        "channel_published",
        channel=channel.name,
        manifest=manifest_id,
        entities=len(entity_lines),
        valid_until=utc_text(manifest_valid),
    )
    return True


def write_channels_index(
    settings: Settings, channels: list[Channel], now: datetime
) -> None:
    entries: dict[str, ChannelIndexEntry] = {}
    for channel in channels:
        manifest = current_manifest(settings, channel)
        if manifest is None:
            continue
        entries[channel.name] = ChannelIndexEntry(
            manifest=f"{channel.name}/manifests/{manifest.manifest_id}",
            manifest_id=manifest.manifest_id,
            published_at=manifest.published_at,
            valid_until=manifest.valid_until,
            digest=manifest.digest,
            entities=manifest.entities,
            logos=manifest.logos,
        )
    settings.out.mkdir(parents=True, exist_ok=True)
    write_json(
        settings.out / "channels.json",
        ChannelsIndex(version=1, updated_at=utc_text(now), channels=entries),
    )


def prune_cas(settings: Settings, channels: list[Channel]) -> dict[str, int]:
    feed_references: set[str] = set()
    signature_references: set[str] = set()
    logo_references: set[str] = set()
    for channel in channels:
        manifest = current_manifest(settings, channel)
        if manifest is None:
            continue
        for source in manifest.sources:
            feed_references.add(source.out)
        for signature in manifest.signatures:
            signature_references.add(signature)
        logos_path = settings.out / channel.name / "current" / "logos.jsonl"
        if logos_path.is_file():
            for path, _ in parse_logos_jsonl(logos_path):
                logo_references.add(path + ".source")
    cas = settings.cas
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
    log_event(
        "cas_pruned",
        feeds=removed["feeds"],
        signatures=removed["signatures"],
        logos=removed["logos"],
    )
    return removed


def publish_all(settings: Settings, channels: ChannelConfig, now: datetime) -> int:
    verified = load_verified_all(settings, channels, now)
    status = EXIT_OK
    with contextlib.ExitStack() as stack:
        # One pool for each publisher policy: the assets base URL is a setting of the
        # process, and channels can have different ones.
        pools: dict[str | None, RpcPool] = {}
        for channel in channels.channels:
            if channel.assets_base_url not in pools:
                pools[channel.assets_base_url] = stack.enter_context(
                    RpcPool(
                        publish_command(settings, channel.assets_base_url),
                        settings.workers,
                    )
                )
            pool = pools[channel.assets_base_url]
            selected, skipped = select_descriptors(channel, verified, now)
            if selected is None:
                status = 4
                continue
            carried = carry_over(settings, channel, selected, verified, now)
            channel_dir = settings.out / channel.name
            channel_dir.mkdir(parents=True, exist_ok=True)
            with (channel_dir / ".lock").open("a+") as lock_file:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
                try:
                    write_release(
                        settings,
                        channel,
                        selected,
                        carried,
                        skipped,
                        verified,
                        now,
                        pool,
                    )
                except HostError as error:
                    log_event(
                        "channel_publish_failed",
                        channel=channel.name,
                        error=str(error),
                    )
                    status = 1
                finally:
                    fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
    write_channels_index(settings, channels.channels, now)
    prune_cas(settings, channels.channels)
    return status


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="publish")
    parser.add_argument("command", choices=["publish", "prune"])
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
        if args.command == "prune":
            prune_cas(settings, channels.channels)
            return EXIT_OK
        return publish_all(settings, channels, now)
    except HostError as error:
        print(f"publish: {error}", file=sys.stderr)
        return EXIT_INPUT


if __name__ == "__main__":
    raise SystemExit(main())
