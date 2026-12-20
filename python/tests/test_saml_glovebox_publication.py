"""Tests of the publication artifacts and the three publication scripts."""

from __future__ import annotations

import asyncio
import base64
import importlib.util
import json
import os
import signal
import socket
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from saml_glovebox import publication as pub


def load_script(name: str):
    path = Path(__file__).resolve().parents[1] / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"publication_script_{name}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


prepare = load_script("prepare")
publish = load_script("publish")
images_script = load_script("images")


def now() -> datetime:
    return datetime(2026, 12, 9, 12, 0, 0, tzinfo=timezone.utc)


def write_config(path: Path, text: str) -> Path:
    path.write_text(text)
    return path


def test_artifact_paths_and_models(tmp_path):
    source = pub.Source(
        url="https://feed.example.org/feed.xml",
        trust="configured",
        certificates=[],
        require_valid_until=False,
        max_validity_seconds=28 * 86400,
        max_stale_seconds=7 * 86400,
    )
    key = pub.verify_key_for(source)
    assert len(key) == 64
    assert pub.feed_bundle("1" * 64, key) == f"feeds/{'1' * 64}/{key}"
    assert (
        pub.signature_bundle("2" * 64, "3" * 64) == f"signatures/{'2' * 64}/{'3' * 64}"
    )
    assert pub.logo_source("a" * 64 + ".png") == f"logos/{'a' * 64}.png.source"
    target = tmp_path / "value.json"
    pub.write_json(target, {"b": 1, "a": 2})
    assert json.loads(target.read_text()) == {"a": 2, "b": 1}
    logos = {("a" * 64 + ".png"): "https://example.org/logo.png"}
    pub.write_logos_jsonl(tmp_path / "logos.jsonl", logos)
    assert pub.parse_logos_jsonl(tmp_path / "logos.jsonl") == [
        ("a" * 64 + ".png", "https://example.org/logo.png")
    ]


def test_the_verify_key_is_that_of_the_executable():
    # The keys are from feed.verify of the executable 0.2.0.
    keys = {
        "https://feed.example.org/feed.xml": (
            "2bb4845e8d30321004a8f61a210a667147d78bd5cb984e5bfa5b450e8903ab0c"
        ),
        "https://feed.example.org/m\u00e9tadonn\u00e9es.xml": (
            "700cf3bae310990eebba1b9908fad7616997c1f6bd8d8ab4a3857583ff6af184"
        ),
        "https://feed.example.org/a\u2028b": (
            "5983a06764e347fa702c3cb2fd7f9e8908a28cea7e5469757c05f8974b2b3323"
        ),
        'https://feed.example.org/a"b': (
            "1a6897cda17d3686fbd9a3196301863428658495169a1a411d66d0b8ee708782"
        ),
    }
    for url, key in keys.items():
        source = pub.Source(url, "configured", [], True, 86400, 86400)
        assert pub.verify_key_for(source) == key, url


def test_prepare_config_has_no_publisher_key(tmp_path):
    (tmp_path / "channels.toml").write_text("""
[default]
sources = [{ url = "https://feed.example.org/feed.xml", trust = "configured" }]
""")
    config = write_config(
        tmp_path / "publish.toml",
        """
[settings]
channels = "channels.toml"
downloads = "downloads"
cas = "cas"
out = "out"
key = "publisher.key"
certificate = "publisher.crt"
valid_for_seconds = 345600
republish_before_seconds = 259200
""",
    )
    settings, channels = prepare.load_config(config)
    assert settings.downloads == (tmp_path / "downloads").resolve()
    assert channels.channels[0].name == "default"
    (tmp_path / "no-key.toml").write_text("""
[settings]
channels = "channels.toml"
downloads = "downloads"
cas = "cas"
""")
    settings, _ = prepare.load_config(tmp_path / "no-key.toml")
    assert settings.cas == (tmp_path / "cas").resolve()


def public_dns(monkeypatch, answers=None):
    """Gives each host name the public address 93.184.216.34, or the ones of `answers`:
    a list of address lists, one for each lookup. Returns the names that were looked up.
    """
    lookups = []

    def getaddrinfo(host, port, *arguments, **named):
        lookups.append(host)
        addresses = ["93.184.216.34"]
        if answers is not None:
            addresses = answers[min(len(lookups), len(answers)) - 1]
        return [
            (
                socket.AF_INET6 if ":" in address else socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                (address, 0),
            )
            for address in addresses
        ]

    monkeypatch.setattr(pub.socket, "getaddrinfo", getaddrinfo)
    return lookups


def test_prepare_fetch_conditional_and_redirects(tmp_path, monkeypatch):
    lookups = public_dns(monkeypatch)
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        # The client gets the checked address, with the name for HTTP and for TLS.
        assert request.url.host == "93.184.216.34"
        assert request.headers["host"] == "example.org"
        assert request.extensions["sni_hostname"] == "example.org"
        assert request.headers["user-agent"] == "saml-glovebox-prepare"
        seen.append((str(request.url), request.headers.get("if-none-match")))
        if request.headers.get("if-none-match") == '"a"':
            return httpx.Response(304, headers={"etag": '"a"'}, request=request)
        if request.url.path == "/redirect":
            return httpx.Response(
                302, headers={"location": "/body.xml"}, request=request
            )
        return httpx.Response(
            200, content=b"body", headers={"etag": '"b"'}, request=request
        )

    settings = prepare.Settings(
        base=tmp_path,
        channels_path=tmp_path / "channels.toml",
        downloads=tmp_path / "downloads",
        cas=tmp_path / "cas",
        workers=2,
        glovebox=["saml-glovebox"],
        http=prepare.HttpSettings(),
    )
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    status, data, headers = asyncio.run(
        prepare.fetch_http(client, settings, "https://example.org/redirect", None, None)
    )
    assert status == 200 and data == b"body"
    assert headers["etag"] == '"b"'
    assert seen[0][0] == "https://93.184.216.34/redirect"
    assert seen[1][0] == "https://93.184.216.34/body.xml"
    # One lookup for each request: the name is not resolved a second time.
    assert lookups == ["example.org", "example.org"]
    status, data, headers = asyncio.run(
        prepare.fetch_http(
            client, settings, "https://example.org/body.xml", '"a"', None
        )
    )
    assert status == 304 and data is None
    assert seen[-1][1] == '"a"'
    asyncio.run(client.aclose())


def test_prepare_writes_the_sources_map_of_the_feed_mode(tmp_path):
    """The trust of each source is a setting of the feed process, not a request."""
    signed = pub.Source(
        url="https://feed.example.org/feed.xml",
        trust="signature",
        certificates=["-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n"],
        require_valid_until=True,
        max_validity_seconds=28 * 86400,
        max_stale_seconds=7 * 86400,
    )
    configured = pub.Source(
        url="file:///srv/local.xml",
        trust="configured",
        certificates=[],
        require_valid_until=False,
        max_validity_seconds=28 * 86400,
        max_stale_seconds=7 * 86400,
    )
    settings = prepare.Settings(
        base=tmp_path,
        channels_path=tmp_path / "channels.toml",
        downloads=tmp_path / "downloads",
        cas=tmp_path / "cas",
        workers=1,
        glovebox=["saml-glovebox"],
        http=prepare.HttpSettings(),
    )
    path = prepare.write_feed_settings(settings, [signed, configured], tmp_path)
    value = json.loads(path.read_text())
    # The file names no folder: the command gives each one as an option.
    assert set(value) == {"mode", "feed"} and set(value["feed"]) == {"sources"}
    sources = value["feed"]["sources"]
    assert sources["file:///srv/local.xml"] == {
        "mode": "configured",
        "require_valid_until": False,
    }
    entry = sources["https://feed.example.org/feed.xml"]
    assert entry["mode"] == "signature" and entry["require_valid_until"] is True
    (certificate,) = entry["certificates"]
    assert set(certificate) == {"sha256", "path"}
    assert certificate["sha256"] == pub.certificate_sha256_pem(signed.certificates[0])
    # The path is a name beneath the certificate folder of the command.
    assert "/" not in certificate["path"]
    assert (tmp_path / certificate["path"]).read_text() == signed.certificates[0]
    assert prepare.feed_command(settings, path) == [
        "saml-glovebox",
        "feed",
        "jsonrpc",
        "--settings",
        str(path),
        "--feed-input-dir",
        str(tmp_path / "downloads"),
        "--store-dir",
        str(tmp_path / "cas"),
        "--feed-certificates-dir",
        str(tmp_path),
    ]


def test_publish_command_has_the_publisher_policy(tmp_path):
    (tmp_path / "channels.toml").write_text("""
[default]
sources = [{ url = "https://feed.example.org/feed.xml", trust = "configured" }]
""")
    text = """
[settings]
channels = "channels.toml"
downloads = "downloads"
cas = "cas"
out = "out"
key = "publisher.key"
certificate = "publisher.crt"
valid_for_seconds = 345600
republish_before_seconds = 259200
mdrpi_publisher = "https://mdq.example.org/"
"""
    settings, _ = publish.load_config(write_config(tmp_path / "publish.toml", text))
    command = publish.publish_command(settings, "https://mdq.example.org/logos/")
    assert command[:3] == ["saml-glovebox", "publish", "jsonrpc"]
    options = dict(zip(command[3::2], command[4::2]))
    assert options == {
        "--publisher-key": str((tmp_path / "publisher.key").resolve()),
        "--publisher-certificate": str((tmp_path / "publisher.crt").resolve()),
        "--store-dir": str((tmp_path / "cas").resolve()),
        "--publish-max-validity-seconds": "345600",
        "--mdrpi-publisher": "https://mdq.example.org/",
        "--assets-base-url": "https://mdq.example.org/logos/",
    }
    assert "--assets-base-url" not in publish.publish_command(settings, None)
    # The key and the profile give the signature method: it is not a setting.
    write_config(tmp_path / "method.toml", text + 'signature_method = "rsa-sha256"\n')
    with pytest.raises(pub.HostError):
        publish.load_config(tmp_path / "method.toml")


def test_publish_config_requires_key_and_loads_verified_cas(tmp_path):
    (tmp_path / "channels.toml").write_text("""
[default]
sources = [{ url = "https://feed.example.org/feed.xml", trust = "configured" }]
""")
    (tmp_path / "publisher.key").write_text("key")
    (tmp_path / "publisher.crt").write_text(
        "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n"
    )
    config = write_config(
        tmp_path / "publish.toml",
        """
[settings]
channels = "channels.toml"
downloads = "downloads"
cas = "cas"
out = "out"
key = "publisher.key"
certificate = "publisher.crt"
valid_for_seconds = 345600
republish_before_seconds = 259200
""",
    )
    settings, channels = publish.load_config(config)
    source = channels.channels[0].sources[0]
    body_hash = "1" * 64
    bodies = pub.source_directory(settings.downloads, source.url) / "bodies"
    bodies.mkdir(parents=True)
    (bodies / f"{body_hash}.xml").write_bytes(b"<xml/>")
    (bodies / f"{body_hash}.json").write_text(
        json.dumps(
            {
                "size": 6,
                "fetched_at": pub.utc_text(now() - timedelta(hours=1)),
                "confirmed_at": pub.utc_text(now() - timedelta(hours=1)),
            }
        )
    )
    bundle = settings.cas / "feeds" / body_hash / pub.verify_key_for(source)
    bundle.mkdir(parents=True)
    pub.write_json(
        bundle / "verified.json",
        pub.VerifiedFile(
            version=1,
            url=source.url,
            body_sha256=body_hash,
            trust=pub.TrustRecord(
                mode="configured", certificate_sha256=[], require_valid_until=False
            ),
            feed_valid_until=pub.utc_text(now() + timedelta(days=2)),
            publication=None,
            skipped={},
            skipped_sha256=pub.sha256_hex(b""),
            descriptors=0,
            descriptors_sha256="3" * 64,
        ),
    )
    (bundle / "descriptors.jsonl").write_text("")
    (bundle / "skipped.jsonl").write_text("")
    loaded = publish.load_verified_all(settings, channels, now())
    assert loaded[source.url].body_sha256 == body_hash
    assert loaded[source.url].out == pub.feed_bundle(
        body_hash, pub.verify_key_for(source)
    )
    missing = write_config(
        tmp_path / "missing-key.toml",
        """
[settings]
channels = "channels.toml"
downloads = "downloads"
cas = "cas"
out = "out"
valid_for_seconds = 345600
republish_before_seconds = 259200
""",
    )
    with pytest.raises(pub.HostError):
        publish.load_config(missing)


A = "https://a.example.org/idp"
B = "https://b.example.org/idp"
C = "https://c.example.org/aa"


def skipped_setup(tmp_path, policy):
    """The publish settings of one source with the policy `on_skipped`."""
    (tmp_path / "channels.toml").write_text(f"""
[default]
sources = [{{ url = "https://feed.example.org/feed.xml", trust = "configured"{policy} }}]
""")
    (tmp_path / "publisher.key").write_text("key")
    (tmp_path / "publisher.crt").write_text(
        "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n"
    )
    config = write_config(
        tmp_path / "publish.toml",
        """
[settings]
channels = "channels.toml"
downloads = "downloads"
cas = "cas"
out = "out"
key = "publisher.key"
certificate = "publisher.crt"
valid_for_seconds = 345600
republish_before_seconds = 259200
""",
    )
    return publish.load_config(config)


def write_body_bundle(settings, source, body_hash, age, entities, skipped):
    """A downloaded body and its bundle in the CAS: `entities` are in the bundle, and
    `skipped` are the lines of skipped.jsonl."""
    bodies = pub.source_directory(settings.downloads, source.url) / "bodies"
    bodies.mkdir(parents=True, exist_ok=True)
    (bodies / f"{body_hash}.xml").write_bytes(b"<xml/>")
    moment = pub.utc_text(now() - age)
    (bodies / f"{body_hash}.json").write_text(
        json.dumps({"size": 6, "fetched_at": moment, "confirmed_at": moment})
    )
    bundle = settings.cas / "feeds" / body_hash / pub.verify_key_for(source)
    bundle.mkdir(parents=True)
    lines = "".join(json.dumps(line) + "\n" for line in skipped)
    (bundle / "skipped.jsonl").write_text(lines)
    counts: dict[str, int] = {}
    for line in skipped:
        counts[line["reason"]] = counts.get(line["reason"], 0) + 1
    pub.write_json(
        bundle / "verified.json",
        pub.VerifiedFile(
            version=1,
            url=source.url,
            body_sha256=body_hash,
            trust=pub.TrustRecord(
                mode="configured", certificate_sha256=[], require_valid_until=False
            ),
            feed_valid_until=pub.utc_text(now() + timedelta(days=10)),
            publication=None,
            skipped=counts,
            skipped_sha256=pub.sha256_hex(lines.encode()),
            descriptors=len(entities),
            descriptors_sha256="3" * 64,
        ),
    )
    (bundle / "descriptors.jsonl").write_text(
        "".join(
            json.dumps(
                {
                    "entity_id": entity_id,
                    # The hash names the body, so each body has its own descriptor.
                    "sha256": pub.sha256_hex(body_hash + entity_id),
                    "valid_until": None,
                    "roles": ["idp"],
                    "logos": [],
                }
            )
            + "\n"
            for entity_id in entities
        )
    )
    return bundle


NEW = "2" * 64
OLD = "1" * 64
FAULT = {"entity_id": B, "reason": "endpoint", "message": "an endpoint has no Location"}
NO_ROLE = {"entity_id": C, "reason": "no_role", "message": "no IdP or SP role"}


def log_lines(capsys):
    return [json.loads(line) for line in capsys.readouterr().err.splitlines()]


def events(capsys, name):
    return [line for line in log_lines(capsys) if line["event"] == name]


def fake_signer(settings, calls):
    """A stand-in for descriptor.sign: it writes result.json to the CAS as the process
    does, and the signed bytes name the time of the signature."""

    def sign(cfg, channel, item, manifest_id, moment, client):
        calls.append(item.entity_id)
        signed = f"<signed at='{pub.utc_text(moment)}'>{item.entity_id}</signed>"
        sidecar = pub.SignatureSidecar(
            signed_sha256=pub.sha256_hex(signed),
            valid_until=pub.utc_text(moment + timedelta(days=4)),
            certificate_sha256="6" * 64,
            certificate_not_after=pub.utc_text(moment + timedelta(days=30)),
            removed_publication=None,
            facts={"version": 2, "protocol": "saml", "entity_id": item.entity_id},
            logos=[],
        )
        out = pub.signature_bundle(item.descriptor_hash, pub.sha256_hex(signed)[:16])
        (settings.cas / out).mkdir(parents=True, exist_ok=True)
        pub.write_json(settings.cas / out / "result.json", sidecar)
        return sidecar, signed.encode(), out

    return sign


def release(settings, channels, moment, monkeypatch, calls):
    """One run of the publisher for the channel: the manifest of its current release."""
    monkeypatch.setattr(publish, "sign_selected", fake_signer(settings, calls))
    monkeypatch.setattr(publish, "publish_command", lambda *arguments: STANDIN)
    channel = channels.channels[0]
    verified = publish.load_verified_all(settings, channels, moment)
    selected, skipped = publish.select_descriptors(channel, verified, moment)
    carried = publish.carry_over(settings, channel, selected, verified, moment)
    publish.write_release(
        settings, channel, selected, carried, skipped, verified, moment
    )
    return publish.current_manifest(settings, channel)


def entity_file(settings, entity_id):
    current = settings.out / "default" / "current" / "entities"
    return (current / f"{pub.sha1_hex(entity_id)}.xml").read_bytes()


def two_releases(tmp_path, monkeypatch, policy, skipped):
    """A release with the entities A and B, then a new body with A that skipped B."""
    settings, channels = skipped_setup(tmp_path, policy)
    source = channels.channels[0].sources[0]
    calls: list[str] = []
    write_body_bundle(settings, source, OLD, timedelta(days=1), [A, B], [])
    first = release(settings, channels, now(), monkeypatch, calls)
    assert (first.entities, first.carried, calls) == (2, [], [A, B])
    write_body_bundle(settings, source, NEW, timedelta(hours=-1), [A], skipped)
    return settings, channels, first, calls


def test_each_skipped_entity_is_a_log_line(tmp_path, capsys):
    settings, channels = skipped_setup(tmp_path, "")
    source = channels.channels[0].sources[0]
    assert source.on_skipped == "fallback"
    write_body_bundle(settings, source, NEW, timedelta(hours=1), [A], [FAULT, NO_ROLE])
    body = publish.load_verified_all(settings, channels, now())[source.url]
    assert [line.entity_id for line in pub.report_skipped(body)] == [B]
    assert [
        (line["entity_id"], line["reason"], line["fault"])
        for line in events(capsys, "entity_skipped")
    ] == [(B, "endpoint", True), (C, "no_role", False)]


def test_skipped_entity_keeps_its_signed_file_of_the_previous_release(
    tmp_path, monkeypatch, capsys
):
    settings, channels, first, calls = two_releases(
        tmp_path, monkeypatch, "", [FAULT, NO_ROLE]
    )
    signed_b = entity_file(settings, B)
    signed_a = entity_file(settings, A)
    later = now() + timedelta(hours=2)
    second = release(settings, channels, later, monkeypatch, calls)
    # A has a new signature of the new body. B has the file of the first release as it
    # is: no new signature, and its validity is the one of the first release.
    assert second.manifest_id != first.manifest_id
    assert (second.entities, second.carried) == (2, [B])
    assert calls == [A, B, A]
    assert entity_file(settings, B) == signed_b
    assert entity_file(settings, A) != signed_a
    lines = {
        line[0]: line
        for line in pub.read_jsonl(
            settings.out / "default" / "current" / "entities.jsonl"
        )
    }
    assert lines[B][3] == pub.utc_text(now() + timedelta(days=4))
    assert lines[A][3] == pub.utc_text(later + timedelta(days=4))
    assert second.valid_until == lines[A][3]
    # The pruning of the CAS keeps the signature of the carried entity.
    assert set(first.signatures) & set(second.signatures) == {
        out for out in first.signatures if lines[B][2] in out
    }
    assert [line["entity_id"] for line in events(capsys, "entity_carried")] == [B]
    # The next release has it from the second one, and nothing changes: no new release.
    third = release(
        settings, channels, later + timedelta(minutes=5), monkeypatch, calls
    )
    assert third.manifest_id == second.manifest_id
    # After the signed validity of the first release, the entity is not published.
    late = now() + timedelta(days=4)
    source = channels.channels[0].sources[0]
    write_body_bundle(settings, source, "3" * 64, timedelta(days=-4), [A], [FAULT])
    capsys.readouterr()
    last = release(settings, channels, late, monkeypatch, calls)
    assert (last.entities, last.carried) == (1, [])
    dropped = events(capsys, "entity_dropped")
    assert [(line["entity_id"], line["reason"]) for line in dropped] == [
        (B, "the signed descriptor of the previous release is expired")
    ]


def test_skipped_entity_is_not_published_with_the_policy_drop(
    tmp_path, monkeypatch, capsys
):
    settings, channels, first, calls = two_releases(
        tmp_path, monkeypatch, ', on_skipped = "drop"', [FAULT]
    )
    second = release(settings, channels, now() + timedelta(hours=2), monkeypatch, calls)
    assert (second.entities, second.carried) == (1, [])
    dropped = events(capsys, "entity_dropped")
    assert [(line["entity_id"], line["reason"]) for line in dropped] == [
        (B, "on_skipped of the source is drop")
    ]


def test_skipped_entity_with_no_previous_release_is_not_published(
    tmp_path, monkeypatch, capsys
):
    settings, channels = skipped_setup(tmp_path, "")
    source = channels.channels[0].sources[0]
    write_body_bundle(settings, source, NEW, timedelta(hours=1), [A], [FAULT])
    manifest = release(settings, channels, now(), monkeypatch, [])
    assert (manifest.entities, manifest.carried) == (1, [])
    assert [line["reason"] for line in events(capsys, "entity_dropped")] == [
        "the channel has no previous release"
    ]


def test_changed_file_of_the_previous_release_is_not_carried(
    tmp_path, monkeypatch, capsys
):
    settings, channels, first, calls = two_releases(tmp_path, monkeypatch, "", [FAULT])
    current = settings.out / "default" / "current" / "entities"
    (current / f"{pub.sha1_hex(B)}.xml").write_bytes(b"<other/>")
    second = release(settings, channels, now() + timedelta(hours=2), monkeypatch, calls)
    assert second.carried == []
    assert [line["reason"] for line in events(capsys, "entity_dropped")] == [
        "the signed descriptor of the previous release is not the signed one"
    ]


def test_skipped_file_must_be_the_file_of_verified_json(tmp_path, capsys):
    settings, channels = skipped_setup(tmp_path, "")
    source = channels.channels[0].sources[0]
    write_body_bundle(settings, source, OLD, timedelta(days=1), [A, B], [])
    bundle = write_body_bundle(settings, source, NEW, timedelta(hours=1), [A], [FAULT])
    (bundle / "skipped.jsonl").write_text("")
    # The new bundle is not usable: an edit cannot hide a skipped entity.
    body = publish.load_verified_all(settings, channels, now())[source.url]
    assert body.body_sha256 == OLD
    assert events(capsys, "verified_bundle_invalid")
    (bundle / "skipped.jsonl").unlink()
    body = publish.load_verified_all(settings, channels, now())[source.url]
    assert body.body_sha256 == OLD


def test_on_skipped_must_be_a_policy(tmp_path):
    for word in ("ignore", "refuse"):
        with pytest.raises(pub.HostError, match="on_skipped"):
            skipped_setup(tmp_path, f', on_skipped = "{word}"')


def test_publish_writes_release_index_and_prunes(tmp_path, monkeypatch):
    (tmp_path / "channels.toml").write_text("""
[default]
sources = [{ url = "https://feed.example.org/feed.xml", trust = "configured" }]
""")
    (tmp_path / "publisher.key").write_text("key")
    (tmp_path / "publisher.crt").write_text(
        "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n"
    )
    config = write_config(
        tmp_path / "publish.toml",
        """
[settings]
channels = "channels.toml"
downloads = "downloads"
cas = "cas"
out = "out"
key = "publisher.key"
certificate = "publisher.crt"
valid_for_seconds = 345600
republish_before_seconds = 259200
keep_manifests = 1
""",
    )
    settings, channels = publish.load_config(config)
    channel = channels.channels[0]
    source = channel.sources[0]
    source.require_valid_until = False
    item_source = source
    body = pub.VerifiedBody(
        source=item_source,
        body_sha256="1" * 64,
        confirmed_at=now() - timedelta(hours=1),
        directory=tmp_path / "cas/feeds/1/2",
        verified=pub.VerifiedFile(
            version=1,
            url=item_source.url,
            body_sha256="1" * 64,
            trust=pub.TrustRecord(
                mode="configured", certificate_sha256=[], require_valid_until=False
            ),
            feed_valid_until=pub.utc_text(now() + timedelta(days=5)),
            publication=None,
            skipped={},
            skipped_sha256=pub.sha256_hex(b""),
            descriptors=0,
            descriptors_sha256="9" * 64,
        ),
        descriptors=[
            pub.DescriptorLine(
                entity_id="https://idp.example.org/idp",
                sha256="3" * 64,
                valid_until=None,
                roles=["idp"],
                logos=[],
            )
        ],
        out="feeds/" + "1" * 64 + "/" + pub.verify_key_for(item_source),
    )
    verified = {item_source.url: body}
    selected_items, skipped = publish.select_descriptors(channel, verified, now())
    assert selected_items is not None and skipped == {}
    calls = []

    def fake_sign(cfg, channel_value, item, manifest_id, moment, client):
        calls.append(item.entity_id)
        return (
            pub.SignatureSidecar(
                signed_sha256="5" * 64,
                valid_until=pub.utc_text(moment + timedelta(days=4)),
                certificate_sha256="6" * 64,
                certificate_not_after=pub.utc_text(moment + timedelta(days=30)),
                removed_publication=None,
                facts={"version": 2, "protocol": "saml", "entity_id": item.entity_id},
                logos=[
                    pub.PublishedLogo(
                        path="a" * 64 + ".png", text="https://logo.example/a.png"
                    )
                ],
            ),
            b"<xml/>",
            "signatures/" + item.descriptor_hash + "/" + "7" * 64,
        )

    monkeypatch.setattr(publish, "sign_selected", fake_sign)
    monkeypatch.setattr(publish, "publish_command", lambda *arguments: STANDIN)
    assert publish.write_release(
        settings, channel, selected_items, {}, {"expired": 2}, verified, now()
    )
    assert not publish.write_release(
        settings, channel, selected_items, {}, {"expired": 2}, verified, now()
    )
    assert len(calls) == 1
    manifests = list((settings.out / "default" / "manifests").iterdir())
    manifest = pub.Manifest.model_validate(
        json.loads((manifests[0] / "manifest.json").read_text())
    )
    assert manifest.skipped == {"expired": 2}
    assert manifest.sources[0].out == body.out
    assert manifest.signatures == ["signatures/" + "3" * 64 + "/" + "7" * 64]
    publish.write_channels_index(settings, channels.channels, now())
    index = pub.ChannelsIndex.model_validate(
        json.loads((settings.out / "channels.json").read_text())
    )
    assert index.channels["default"].manifest_id == manifest.manifest_id
    keep_feed = settings.cas / body.out
    drop_feed = keep_feed.parent / "drop"
    keep_signature = settings.cas / manifest.signatures[0]
    drop_signature = settings.cas / "signatures" / ("3" * 64) / "drop"
    keep_logo = settings.cas / "logos" / ("a" * 64 + ".png.source")
    drop_logo = settings.cas / "logos" / "drop.source"
    for path in [keep_feed, drop_feed, keep_signature, drop_signature]:
        path.mkdir(parents=True)
    keep_logo.parent.mkdir(parents=True)
    keep_logo.write_text("keep")
    drop_logo.write_text("drop")
    removed = publish.prune_cas(settings, channels.channels)
    assert removed == {"feeds": 1, "signatures": 1, "logos": 1}
    assert keep_feed.is_dir() and not drop_feed.exists()
    assert keep_signature.is_dir() and not drop_signature.exists()
    assert keep_logo.is_file() and not drop_logo.exists()


def images_config(tmp_path: Path, backend: str, extra: str, manifest_path: str) -> Path:
    (tmp_path / "channels.toml").write_text("""
[default]
sources = [{ url = "https://feed.example.org/feed.xml", trust = "configured" }]
""")
    (tmp_path / "out" / manifest_path).mkdir(parents=True)
    (tmp_path / "out" / "channels.json").write_text(
        json.dumps(
            {
                "version": 1,
                "updated_at": pub.utc_text(now()),
                "channels": {
                    "default": {
                        "manifest": manifest_path,
                        "manifest_id": "m1",
                        "published_at": pub.utc_text(now()),
                        "valid_until": pub.utc_text(now() + timedelta(days=1)),
                        "digest": "1" * 64,
                        "entities": 1,
                        "logos": None,
                    }
                },
            }
        )
    )
    return write_config(
        tmp_path / "publish.toml",
        f"""
[settings]
channels = "channels.toml"
out = "out"

[images]
backend = "{backend}"
max_source_bytes = 1024
max_png_bytes = 1024
{extra}
""",
    )


def test_images_command_backend_and_incremental_state(tmp_path, monkeypatch):
    png = b"\x89PNG\r\n\x1a\n" + b"x" * 4
    source_text = "data:image/png;base64," + base64.b64encode(png).decode()
    logo_path = "b" * 64 + ".png"
    config = images_config(
        tmp_path,
        "command",
        """
[images.command]
normalize = ["cp", "{input}", "{output}"]
""",
        "default/manifests/m1",
    )
    (tmp_path / "out/default/manifests/m1/logos.jsonl").write_text(
        json.dumps([logo_path, source_text]) + "\n"
    )
    settings = images_script.load_config(config)
    assert settings.images.logos == (tmp_path / "out/logos").resolve()
    assert settings.images.work == (tmp_path / "images-work").resolve()
    calls = 0
    original = images_script.normalize_command

    def count_normalize(*args, **kwargs):
        nonlocal calls
        calls += 1
        return original(*args, **kwargs)

    monkeypatch.setattr(images_script, "normalize_command", count_normalize)
    names = pub.channel_names(settings.channels_path)
    assert asyncio.run(images_script.run_images_async(settings, names, now())) == 0
    assert (settings.images.logos / logo_path).read_bytes() == png
    assert calls == 1
    assert not (settings.images.logos / "state.json").exists()
    assert (settings.images.work / "state.json").is_file()
    index = pub.LogosIndex.model_validate(
        json.loads((settings.out / "logos.json").read_text())
    )
    assert index.path == "logos"
    assert index.files[logo_path].png_sha256 == pub.sha256_hex(png)
    assert asyncio.run(images_script.run_images_async(settings, names, now())) == 0
    assert calls == 1


def test_images_imgproxy_uses_local_files_and_signs(tmp_path):
    spec = images_script.ImgproxySpec(
        base_url="http://imgproxy:8080",
        local_root="/sources",
        options=["rs:fit:512:512", "fm:png"],
        key=bytes.fromhex("01" * 32),
        salt=bytes.fromhex("02" * 16),
        timeout_seconds=10,
    )
    logo_path = "c" * 64 + ".png"
    url = images_script.imgproxy_url(spec, logo_path)
    assert url.startswith("http://imgproxy:8080/")
    assert "/insecure/" not in url
    encoded = url.rsplit("/", 1)[1]
    source = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)).decode()
    assert source == f"local:///sources/{logo_path}"
    insecure = images_script.ImgproxySpec(
        base_url="http://imgproxy:8080",
        local_root="/sources",
        options=["fm:png"],
        key=None,
        salt=None,
        timeout_seconds=10,
    )
    assert "/insecure/fm:png/" in images_script.imgproxy_url(
        insecure, f"sources/{logo_path}"
    )


def test_images_imgproxy_process_logo_uses_local_source_file(tmp_path):
    png = b"\x89PNG\r\n\x1a\n" + b"z" * 4
    logo_path = "d" * 64 + ".png"
    source_text = "data:image/png;base64," + base64.b64encode(png).decode()
    images = images_script.ImageSettings(
        backend="imgproxy",
        work=tmp_path / "work",
        logos=tmp_path / "out" / "logos",
        source_dir="sources",
        max_source_bytes=1024,
        max_png_bytes=1024,
        workers=1,
        command=None,
        imgproxy=images_script.ImgproxySpec(
            base_url="http://imgproxy:8080",
            local_root="/sources",
            options=["fm:png"],
            key=None,
            salt=None,
            timeout_seconds=5,
        ),
    )
    settings = images_script.Settings(
        base=tmp_path,
        channels_path=tmp_path / "channels.toml",
        out=tmp_path / "out",
        images=images,
    )
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        return httpx.Response(200, content=png, request=request)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    state = asyncio.run(
        images_script.process_logo(
            settings,
            client,
            logo_path,
            source_text,
            {},
            asyncio.Semaphore(1),
        )
    )
    asyncio.run(client.aclose())
    assert state["png_sha256"] == pub.sha256_hex(png)
    assert (images.work / "sources" / logo_path).read_bytes() == png
    assert (images.logos / logo_path).read_bytes() == png
    assert "/insecure/fm:png/" in seen["url"]
    encoded = seen["url"].rsplit("/", 1)[1]
    local = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)).decode()
    assert local == f"local:///sources/{logo_path}"


def test_the_process_of_a_client_does_not_get_the_secrets_of_the_host(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("PGPASSWORD", "secret")
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    command = [
        sys.executable,
        str(Path(__file__).with_name("saml_glovebox_standin.py")),
    ]
    with pub.RpcClient(command) as client:
        environment = client.call("environment", {})
    assert "secret" not in environment.values()
    assert "TMPDIR" not in environment
    with pub.RpcClient(command, env={"ONLY": "this"}) as client:
        environment = client.call("environment", {})
    assert environment["ONLY"] == "this"
    assert "PATH" not in environment


STANDIN = [sys.executable, str(Path(__file__).with_name("saml_glovebox_standin.py"))]


def test_host_errors_are_errors_of_the_sdk():
    from saml_glovebox import GloveboxError

    assert issubclass(pub.HostError, GloveboxError)
    assert issubclass(pub.PublishError, GloveboxError)


def test_a_client_keeps_one_process_for_its_calls():
    with pub.RpcClient(STANDIN) as client:
        first = client.call("pid_object", {})
        assert client.call("echo", {"a": 1}) == {"a": 1}
        assert client.call("pid_object", {}) == first


def test_an_error_reply_is_a_publish_error_and_the_process_stays():
    with pub.RpcClient(STANDIN) as client:
        pid = client.call("pid_object", {})
        with pytest.raises(pub.PublishError) as refused:
            client.call("error", {"code": -32010, "data": {"reason": "signature"}})
        assert refused.value.code == -32010
        assert refused.value.data == {"reason": "signature"}
        assert client.call("pid_object", {}) == pid


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


@pytest.mark.parametrize(
    "method, params, cause",
    [
        ("sleep", {"seconds": 30}, "no reply in"),
        ("partial", {}, "no reply in"),
        ("wrong_id", {}, "not a JSON-RPC reply to this request"),
        ("numeric_id", {}, "not a JSON-RPC reply to this request"),
        ("bad_version", {}, "not a JSON-RPC reply to this request"),
        ("both", {}, "not a JSON-RPC reply to this request"),
        ("neither", {}, "not a JSON-RPC reply to this request"),
        ("error_null", {}, "not a JSON-RPC error"),
        ("not_json", {}, "not JSON"),
        ("null", {}, "the result is not an object"),
        ("pid", {}, "the result is not an object"),
        ("twice_object", {}, "bytes after the reply"),
        ("crash", {"status": 7}, "stopped with status 7"),
        ("exit", {}, "stopped with status 0"),
    ],
)
def test_a_reply_that_is_not_the_reply_stops_the_process(method, params, cause, capsys):
    with pub.RpcClient(STANDIN, timeout=0.5) as client:
        pid = client.call("pid_object", {})["pid"]
        with pytest.raises(pub.HostError, match=cause):
            client.call(method, params)
        # The process is stopped, and not left to answer a later call.
        assert not alive(pid)
        assert client.process is None
        stopped = events(capsys, "glovebox_stopped")
        assert stopped[0]["method"] == method and stopped[0]["level"] == "error"
        # No later call gets a reply: the caller does not go on with a process that failed.
        with pytest.raises(pub.HostError, match="closed"):
            client.call("echo", {})


def test_the_time_limit_of_a_call(capsys):
    with pub.RpcClient(STANDIN, timeout=30) as client:
        start = time.monotonic()
        with pytest.raises(pub.HostError, match="no reply in 0.3 s"):
            client.call("sleep", {"seconds": 30}, timeout=0.3)
        assert time.monotonic() - start < 5
        for bad in (0, -1, float("inf"), float("nan")):
            with pytest.raises(ValueError):
                client.call("echo", {}, timeout=bad)
    with pytest.raises(ValueError):
        pub.RpcClient(STANDIN, timeout=0)


def test_a_reply_larger_than_the_limit(monkeypatch):
    monkeypatch.setattr(pub, "MAX_REPLY_BYTES", 4096)
    with pub.RpcClient(STANDIN, timeout=5) as client:
        assert client.call("echo", {"a": "x" * 1000}) == {"a": "x" * 1000}
        pid = client.call("pid_object", {})["pid"]
        with pytest.raises(pub.HostError, match="the reply is too large"):
            client.call("echo", {"a": "x" * 5000})
        assert not alive(pid)


def test_a_second_reply_line_after_the_call_is_not_the_reply_of_the_next_call():
    with pub.RpcClient(STANDIN, timeout=5) as client:
        pid = client.call("pid_object", {})["pid"]
        assert client.call("late_second", {"seconds": 0.1}) == {}
        time.sleep(0.5)
        with pytest.raises(pub.HostError):
            client.call("echo", {"mine": True})
        assert not alive(pid)


def test_a_process_that_stopped_between_two_calls_fails_the_next_call():
    with pub.RpcClient(STANDIN, timeout=5) as client:
        client.call("reply_then_stop", {"value": {"a": 1}, "status": 0})
        time.sleep(0.3)
        with pytest.raises(pub.HostError):
            client.call("echo", {})


def test_an_exit_status_after_the_last_reply_is_an_error():
    with pytest.raises(pub.HostError, match="stopped with status 7"):
        with pub.RpcClient(STANDIN, timeout=5) as client:
            client.call("reply_then_stop", {"value": {}, "status": 7})
    # The exception of the block is not replaced.
    with pytest.raises(KeyError):
        with pub.RpcClient(STANDIN, timeout=5) as client:
            client.call("reply_then_stop", {"value": {}, "status": 7})
            raise KeyError("of the caller")


def test_a_stopped_process_takes_its_descendants_with_it():
    with pub.RpcClient(STANDIN, timeout=0.5) as client:
        pids = client.call("child", {})
        assert alive(pids["child"])
        with pytest.raises(pub.HostError):
            client.call("sleep", {"seconds": 30})
        # The process group is killed, and not only the process.
        deadline = time.monotonic() + 5
        while alive(pids["child"]) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert not alive(pids["child"])


def test_a_closed_client_takes_no_call():
    client = pub.RpcClient(STANDIN)
    client.close()
    with pytest.raises(pub.HostError, match="closed"):
        client.call("echo", {})
    client.close()


def test_a_command_that_does_not_start():
    with pytest.raises(pub.HostError, match="does not start"):
        pub.RpcClient(["/no/such/saml-glovebox"])


@pytest.mark.parametrize(
    "url, pinned, host, sni",
    [
        (
            "https://feed.example.org/a/b.xml?x=1",
            "https://93.184.216.34/a/b.xml?x=1",
            "feed.example.org",
            {"sni_hostname": "feed.example.org"},
        ),
        (
            "https://feed.example.org:8443/a",
            "https://93.184.216.34:8443/a",
            "feed.example.org:8443",
            {"sni_hostname": "feed.example.org"},
        ),
        ("http://feed.example.org/a", "http://93.184.216.34/a", "feed.example.org", {}),
    ],
)
def test_a_pinned_request_has_the_checked_address(monkeypatch, url, pinned, host, sni):
    lookups = public_dns(monkeypatch)
    request = pub.pinned_request(url)
    assert request.url == pinned
    assert request.headers == {"Host": host}
    assert request.extensions == sni
    assert lookups == ["feed.example.org"]


def test_a_pinned_request_to_an_ipv6_address(monkeypatch):
    public_dns(monkeypatch, [["2606:2800:220:1:248:1893:25c8:1946"]])
    request = pub.pinned_request("https://feed.example.org/a")
    assert request.url == "https://[2606:2800:220:1:248:1893:25c8:1946]/a"


@pytest.mark.parametrize(
    "addresses",
    [
        ["127.0.0.1"],
        ["10.0.0.5"],
        ["192.168.1.10"],
        ["169.254.169.254"],
        ["::1"],
        ["::ffff:10.0.0.5"],
        ["fd00::1"],
        # One private address among public ones is refused: the client could get it.
        ["93.184.216.34", "10.0.0.5"],
    ],
)
def test_a_host_with_an_address_that_is_not_public_is_refused(monkeypatch, addresses):
    public_dns(monkeypatch, [addresses])
    with pytest.raises(pub.HostError, match="non-public address"):
        pub.pinned_request("https://feed.example.org/a")


@pytest.mark.parametrize(
    "url",
    [
        "ftp://feed.example.org/a",
        "file:///etc/passwd",
        "https:///a",
        "https://user:secret@feed.example.org/a",
        "https://feed.example.org:port/a",
    ],
)
def test_a_url_that_is_not_a_plain_web_url_is_refused(monkeypatch, url):
    lookups = public_dns(monkeypatch)
    with pytest.raises(pub.HostError):
        pub.pinned_request(url)
    assert lookups == []


def test_a_second_answer_of_the_dns_is_not_used(tmp_path, monkeypatch):
    """DNS rebinding: the first answer is public and passes the check, and a second
    lookup would give a private address. The HTTP client gets the first address and
    never a name, so it cannot do the second lookup."""
    lookups = public_dns(monkeypatch, [["93.184.216.34"], ["10.0.0.5"]])
    hosts = []

    def handler(request: httpx.Request) -> httpx.Response:
        hosts.append(request.url.host)
        return httpx.Response(200, content=b"body", request=request)

    settings = prepare.Settings(
        base=tmp_path,
        channels_path=tmp_path / "channels.toml",
        downloads=tmp_path / "downloads",
        cas=tmp_path / "cas",
        workers=1,
        glovebox=["saml-glovebox"],
        http=prepare.HttpSettings(),
    )
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    status, data, _ = asyncio.run(
        prepare.fetch_http(client, settings, "https://rebind.example.org/a", None, None)
    )
    asyncio.run(client.aclose())
    assert status == 200 and data == b"body"
    assert hosts == ["93.184.216.34"]
    assert lookups == ["rebind.example.org"]


def test_a_redirect_to_a_private_address_is_refused(tmp_path, monkeypatch):
    public_dns(monkeypatch, [["93.184.216.34"], ["10.0.0.5"]])

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            302, headers={"location": "https://internal.example.org/x"}, request=request
        )

    settings = prepare.Settings(
        base=tmp_path,
        channels_path=tmp_path / "channels.toml",
        downloads=tmp_path / "downloads",
        cas=tmp_path / "cas",
        workers=1,
        glovebox=["saml-glovebox"],
        http=prepare.HttpSettings(),
    )
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    with pytest.raises(pub.HostError, match="non-public address"):
        asyncio.run(
            prepare.fetch_http(
                client, settings, "https://feed.example.org/a", None, None
            )
        )
    asyncio.run(client.aclose())


def test_the_logo_download_has_the_checked_address(monkeypatch):
    lookups = public_dns(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "93.184.216.34"
        assert request.headers["host"] == "logo.example.org"
        assert request.extensions["sni_hostname"] == "logo.example.org"
        assert request.headers["user-agent"] == "saml-glovebox-images"
        return httpx.Response(200, content=b"png", request=request)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    status, data, _ = asyncio.run(
        images_script.fetch_logo_url(
            client, "https://logo.example.org/a.png", None, None, 1000
        )
    )
    asyncio.run(client.aclose())
    assert status == 200 and data == b"png"
    assert lookups == ["logo.example.org"]


def prepare_config(tmp_path, urls):
    sources = ", ".join(f'{{ url = "{url}", trust = "configured" }}' for url in urls)
    (tmp_path / "channels.toml").write_text(f"[default]\nsources = [{sources}]\n")
    return write_config(
        tmp_path / "prepare.toml",
        '[settings]\nchannels = "channels.toml"\ndownloads = "downloads"\ncas = "cas"\n',
    )


def test_prepare_fetch_has_the_status_1_if_a_source_is_not_downloaded(tmp_path, capsys):
    present = tmp_path / "present.xml"
    present.write_text("<xml/>")
    good = f"file://{present}"
    missing = f"file://{tmp_path}/missing.xml"
    config = prepare_config(tmp_path, [good])
    assert prepare.main(["fetch", "--config", str(config)]) == 0
    assert not events(capsys, "prepare_incomplete")
    # One source of two fails: the other is downloaded, and the status is 1.
    config = prepare_config(tmp_path, [good, missing])
    assert prepare.main(["fetch", "--config", str(config)]) == 1
    lines = log_lines(capsys)
    failed = [line for line in lines if line["event"] == "feed_download_failed"]
    assert [line["url"] for line in failed] == [missing]
    summary = [line for line in lines if line["event"] == "prepare_incomplete"][0]
    assert summary["not_fetched"] == 1 and summary["level"] == "error"
    # Each source fails.
    config = prepare_config(tmp_path, [missing])
    assert prepare.main(["fetch", "--config", str(config)]) == 1
    # A config that is wrong keeps the status 2.
    assert prepare.main(["fetch", "--config", str(tmp_path / "none.toml")]) == 2


def test_prepare_verify_has_the_status_1_if_a_source_is_not_verified(
    tmp_path, monkeypatch, capsys
):
    present = tmp_path / "present.xml"
    present.write_text("<xml/>")
    good = f"file://{present}"
    other = f"file://{tmp_path}/other.xml"
    (tmp_path / "other.xml").write_text("<xml/>")
    config = prepare_config(tmp_path, [good, other])
    verified = {good: object(), other: object()}
    monkeypatch.setattr(prepare, "verify_all", lambda *arguments: dict(verified))
    assert prepare.main(["verify", "--config", str(config)]) == 0
    del verified[other]
    assert prepare.main(["verify", "--config", str(config)]) == 1
    assert events(capsys, "prepare_incomplete")[0]["not_verified"] == 1
    verified.clear()
    assert prepare.main(["prepare", "--config", str(config)]) == 1


def test_prepare_goes_on_after_a_process_that_gives_no_reply(
    tmp_path, monkeypatch, capsys
):
    """A source whose verification stops its process is the failure of that source only."""
    first = tmp_path / "first.xml"
    second = tmp_path / "second.xml"
    first.write_text("<a/>")
    second.write_text("<b/>")
    urls = [f"file://{first}", f"file://{second}"]
    config = prepare_config(tmp_path, urls)
    assert prepare.main(["fetch", "--config", str(config)]) == 0
    seen = []

    def verify_source(settings, source, moment, command):
        seen.append(source.url)
        with pub.RpcClient(command) as client:
            if source.url == urls[0]:
                # The stand-in sleeps: the call ends at its time limit.
                client.call("sleep", {"seconds": 30}, timeout=0.3)
            return client.call("echo", {"url": source.url})

    monkeypatch.setattr(prepare, "verify_source", verify_source)
    monkeypatch.setattr(prepare, "feed_command", lambda *arguments: STANDIN)
    settings, channels = prepare.load_config(config)
    results = prepare.verify_all(settings, channels, now())
    assert sorted(seen) == sorted(urls)
    assert results == {urls[1]: {"url": urls[1]}}
    failed = events(capsys, "feed_verify_failed")
    assert failed[0]["url"] == urls[0] and "no reply in 0.3 s" in failed[0]["error"]


def test_a_bundle_file_with_a_wrong_form_is_an_invalid_bundle(tmp_path, capsys):
    settings, channels = skipped_setup(tmp_path, "")
    source = channels.channels[0].sources[0]
    write_body_bundle(settings, source, OLD, timedelta(days=1), [A, B], [])
    bundle = write_body_bundle(settings, source, NEW, timedelta(hours=1), [A], [])
    for name, text in [
        ("verified.json", json.dumps({"version": 1, "unknown": True})),
        ("descriptors.jsonl", json.dumps({"entity_id": 7}) + "\n"),
    ]:
        saved = (bundle / name).read_text()
        (bundle / name).write_text(text)
        # No ValidationError leaves the function: the host goes on with the older bundle.
        with pytest.raises(pub.HostError, match="wrong form"):
            pub.load_verified_bundle(settings.cas, source, NEW, now())
        body = publish.load_verified_all(settings, channels, now())[source.url]
        assert body.body_sha256 == OLD
        assert events(capsys, "verified_bundle_invalid")
        (bundle / name).write_text(saved)
    body = publish.load_verified_all(settings, channels, now())[source.url]
    assert body.body_sha256 == NEW


def test_each_feed_body_has_its_own_process(tmp_path, monkeypatch):
    """The executable is a wrapper that writes a line for each start and each request."""
    files = [tmp_path / name for name in ("first.xml", "second.xml", "third.xml")]
    for file in files:
        file.write_text(f"<{file.stem}/>")
    config = prepare_config(tmp_path, [f"file://{file}" for file in files])
    assert prepare.main(["fetch", "--config", str(config)]) == 0
    starts = tmp_path / "starts"
    refuse = tmp_path / "refuse.py"
    refuse.write_text(f"""
import json, os, sys
for line in sys.stdin:
    request = json.loads(line)
    with open({str(starts)!r}, "a") as file:
        file.write(f"{{os.getpid()}} {{request['method']}}\\n")
    error = {{"code": -32010, "message": "refused", "data": {{"reason": "signature"}}}}
    reply = {{"jsonrpc": "2.0", "id": request["id"], "error": error}}
    print(json.dumps(reply), flush=True)
""")
    monkeypatch.setattr(
        prepare, "feed_command", lambda *arguments: [sys.executable, str(refuse)]
    )
    settings, channels = prepare.load_config(config)
    assert prepare.verify_all(settings, channels, now()) == {}
    calls = [line.split() for line in starts.read_text().splitlines()]
    assert [method for _, method in calls] == ["feed.verify"] * 3
    assert len({pid for pid, _ in calls}) == 3


@pytest.mark.parametrize("failing", [False, True])
def test_a_process_signs_one_chunk(tmp_path, monkeypatch, failing):
    """The results keep the order of the entities, and a failure fails the release."""
    settings, channels = skipped_setup(tmp_path, "")
    source = channels.channels[0].sources[0]
    entities = [f"https://idp{n}.example.org/idp" for n in range(7)]
    write_body_bundle(settings, source, NEW, timedelta(hours=1), entities, [])
    pids = {}
    calls = []
    sign = fake_signer(settings, calls)

    def sign_in_process(cfg, channel, item, manifest_id, moment, client):
        if failing and item.entity_id == entities[4]:
            client.call("crash", {"status": 7})
        pids[item.entity_id] = client.call("pid_object", {})["pid"]
        return sign(cfg, channel, item, manifest_id, moment, client)

    monkeypatch.setattr(publish, "SIGN_CHUNK", 3)
    monkeypatch.setattr(publish, "publish_command", lambda *arguments: STANDIN)
    monkeypatch.setattr(publish, "sign_selected", sign_in_process)
    status = publish.publish_all(settings, channels, now())
    if failing:
        assert status == 1
        assert publish.current_manifest(settings, channels.channels[0]) is None
        return
    assert status == 0
    groups = [{pids[e] for e in entities[n : n + 3]} for n in (0, 3, 6)]
    assert [len(group) for group in groups] == [1, 1, 1]
    assert len(set.union(*groups)) == 3
    for entity_id in entities:
        assert entity_id.encode() in entity_file(settings, entity_id)
    # A channel with no change starts no process.
    pids.clear()
    assert publish.publish_all(settings, channels, now()) == 0
    assert pids == {}
