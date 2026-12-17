"""Tests of the host proof of concept `saml_glovebox.publish_host`."""

from __future__ import annotations

import base64
import json
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path

from saml_glovebox import publish_host as host


def now():
    return datetime(2026, 12, 9, 12, 0, 0, tzinfo=timezone.utc)


def settings(tmp_path: Path, **changes):
    values = {
        "base": tmp_path,
        "channels_path": tmp_path / "channels.toml",
        "downloads": tmp_path / "downloads",
        "cas": tmp_path / "cas",
        "out": tmp_path / "out",
        "key": tmp_path / "publisher.key",
        "certificate": tmp_path / "publisher.crt",
        "valid_for_seconds": 4 * 86400,
        "republish_before_seconds": 3 * 86400,
        "keep_manifests": 3,
        "workers": 2,
        "signature_method": "rsa-sha256",
        "mdrpi_publisher": "https://mdq.example.org/",
        "glovebox": ["saml-glovebox"],
        "images": None,
    }
    values.update(changes)
    return host.Settings(**values)


def source():
    return host.Source(
        url="https://feed.example.org/feed.xml",
        trust="configured",
        certificates=[],
        require_valid_until=False,
        max_validity_seconds=28 * 86400,
        max_stale_seconds=7 * 86400,
    )


def body(item_source):
    return host.VerifiedBody(
        source=item_source,
        body_sha256="1" * 64,
        confirmed_at=now() - timedelta(hours=1),
        directory=Path("/tmp/cas/feeds/1/2"),
        verified={
            "feed_valid_until": host.utc_text(now() + timedelta(days=5)),
            "publication": None,
        },
        descriptors=[],
        out="feeds/" + "1" * 64 + "/" + "2" * 64,
    )


def selected(item_source):
    item = host.VerifiedBody(
        source=item_source,
        body_sha256="1" * 64,
        confirmed_at=now() - timedelta(hours=1),
        directory=Path("/tmp/cas/feeds/1/2"),
        verified={},
        descriptors=[],
        out="feeds/" + "1" * 64 + "/" + "2" * 64,
    )
    return {
        "https://idp.example.org/idp": host.Selected(
            "https://idp.example.org/idp",
            "3" * 64,
            {"entity_id": "https://idp.example.org/idp", "valid_until": None},
            0,
            item,
        )
    }


def test_channel_is_current_detects_the_same_release(tmp_path):
    item_source = source()
    cfg = host.ChannelConfig(settings(tmp_path), [])
    (tmp_path / "publisher.crt").write_text(
        "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n"
    )
    channel = host.Channel("default", [item_source], None)
    selected_items = selected(item_source)
    verified = {item_source.url: body(item_source)}
    _, signing_inputs = host.inputs_key(cfg.settings)
    manifest = {
        "manifest_id": "20261209T120000Z-abc",
        "digest": host.selection_digest(selected_items),
        "valid_until": host.utc_text(now() + timedelta(days=4)),
        "signing_inputs": signing_inputs,
        "logos": None,
        "sources": [
            {
                "url": item_source.url,
                "body_sha256": "1" * 64,
            }
        ],
    }
    entities = cfg.settings.out / channel.name / "current" / "entities"
    entities.mkdir(parents=True)
    (entities / "a.xml").write_text("x")
    (entities / "a.json").write_text("{}")
    assert host.channel_is_current(
        cfg, channel, selected_items, verified, manifest, signing_inputs, now()
    )
    manifest["digest"] = "4" * 64
    assert not host.channel_is_current(
        cfg, channel, selected_items, verified, manifest, signing_inputs, now()
    )


def test_write_release_reuses_prunes_and_indexes(tmp_path, monkeypatch):
    item_source = source()
    channel = host.Channel("default", [item_source], None)
    cfg = host.ChannelConfig(settings(tmp_path, keep_manifests=1), [channel])
    (tmp_path / "publisher.crt").write_text(
        "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n"
    )
    selected_items = selected(item_source)
    verified = {item_source.url: body(item_source)}
    calls = []

    def fake_sign(config, channel_value, item, manifest_id, moment, pool):
        calls.append(item.entity_id)
        return {
            "signed_sha256": "5" * 64,
            "valid_until": host.utc_text(moment + timedelta(days=4)),
            "certificate_sha256": "6" * 64,
            "certificate_not_after": host.utc_text(moment + timedelta(days=30)),
            "removed_publication": None,
            "facts": {
                "version": 2,
                "protocol": "saml",
                "entity_id": item.entity_id,
            },
            "logos": [
                {"path": "a" * 64 + ".png", "text": "https://logo.example/a.png"}
            ],
            "_signed_xml": b"<xml/>",
            "_out": "signatures/" + item.descriptor_hash + "/" + "7" * 64,
        }

    monkeypatch.setattr(host, "sign_selected", fake_sign)
    written = host.write_release(
        cfg, channel, selected_items, {"expired": 2}, verified, now(), None
    )
    assert written is True
    assert (
        host.write_release(
            cfg, channel, selected_items, {"expired": 2}, verified, now(), None
        )
        is False
    )
    assert len(calls) == 1
    manifests = list((cfg.settings.out / "default" / "manifests").iterdir())
    assert len(manifests) == 1
    manifest = json.loads((manifests[0] / "manifest.json").read_text())
    assert manifest["skipped"] == {"expired": 2}
    assert manifest["sources"][0]["out"] == "feeds/" + "1" * 64 + "/" + "2" * 64
    assert manifest["signatures"] == ["signatures/" + "3" * 64 + "/" + "7" * 64]
    assert (
        manifests[0]
        / "entities"
        / (host.sha1_hex("https://idp.example.org/idp") + ".xml")
    ).is_file()

    host.write_channels_index(cfg, now())
    index = json.loads((cfg.settings.out / "channels.json").read_text())
    assert index["channels"]["default"]["manifest_id"] == manifest["manifest_id"]

    cas = cfg.settings.cas
    keep_feed = cas / manifest["sources"][0]["out"]
    drop_feed = keep_feed.parent / "drop"
    keep_signature = cas / manifest["signatures"][0]
    drop_signature = cas / "signatures" / ("3" * 64) / "drop"
    keep_logo = cas / "logos" / ("a" * 64 + ".png.source")
    drop_logo = cas / "logos" / "drop.source"
    for path in [
        keep_feed,
        drop_feed,
        keep_signature,
        drop_signature,
    ]:
        path.mkdir(parents=True)
    keep_logo.parent.mkdir(parents=True)
    keep_logo.write_text("keep")
    drop_logo.write_text("drop")
    removed = host.prune_cas(cfg)
    assert removed == {"feeds": 1, "signatures": 1, "logos": 1}
    assert keep_feed.is_dir()
    assert not drop_feed.exists()
    assert keep_signature.is_dir()
    assert not drop_signature.exists()
    assert keep_logo.is_file()
    assert not drop_logo.exists()


def test_run_images_writes_artifacts_and_index(tmp_path):
    cfg = host.ChannelConfig(
        settings(tmp_path, keep_manifests=3),
        [host.Channel("default", [], None)],
    )
    cfg.settings.out.mkdir(parents=True)
    (cfg.settings.out / "default" / "current").mkdir(parents=True)
    png = b"\x89PNG\r\n\x1a\n" + b"x" * 4
    source_text = "data:image/png;base64," + base64.b64encode(png).decode()
    logo_path = "b" * 64 + ".png"
    (cfg.settings.out / "default" / "current" / "logos.jsonl").write_text(
        json.dumps([logo_path, source_text]) + "\n"
    )
    cfg.settings.images = host.ImageSettings(
        work=tmp_path / "images-work",
        logos=cfg.settings.out / "logos",
        normalize=["cp", "{input}", "{output}"],
        max_source_bytes=1024,
        max_png_bytes=1024,
    )
    status = host.run_images(cfg, now())
    assert status == host.EXIT_OK
    assert (cfg.settings.images.logos / logo_path).read_bytes() == png
    assert not (cfg.settings.images.logos / "state.json").exists()
    assert (cfg.settings.images.work / "state.json").is_file()
    index = json.loads((cfg.settings.out / "logos.json").read_text())
    assert index["path"] == "logos"
    assert logo_path in index["files"]
    assert index["files"][logo_path]["png_sha256"] == host.sha256_hex(png)


def test_load_config_defaults_images_to_out_logos(tmp_path):
    (tmp_path / "channels.toml").write_text("""
[default]
sources = [{ url = "https://feed.example.org/feed.xml", trust = "configured" }]
""")
    (tmp_path / "publish.toml").write_text("""
[settings]
channels = "channels.toml"
downloads = "downloads"
cas = "cas"
out = "out"
key = "publisher.key"
certificate = "publisher.crt"
valid_for_seconds = 345600
republish_before_seconds = 259200

[images]
normalize = ["cp", "{input}", "{output}"]
""")
    cfg = host.load_config(tmp_path / "publish.toml")
    assert cfg.settings.images is not None
    assert cfg.settings.images.logos == (tmp_path / "out" / "logos").resolve()
    assert cfg.settings.images.work == (tmp_path / "images-work").resolve()


def test_fetch_source_sends_conditional_headers(tmp_path, monkeypatch):
    (tmp_path / "channels.toml").write_text("""
[default]
sources = [{ url = "https://feed.example.org/feed.xml", trust = "configured" }]
""")
    (tmp_path / "publish.toml").write_text("""
[settings]
channels = "channels.toml"
downloads = "downloads"
cas = "cas"
out = "out"
key = "publisher.key"
certificate = "publisher.crt"
valid_for_seconds = 345600
republish_before_seconds = 259200
""")
    cfg = host.load_config(tmp_path / "publish.toml")
    item_source = cfg.channels[0].sources[0]
    directory = host.source_directory(cfg.settings, item_source.url)
    directory.mkdir(parents=True)
    (directory / "latest.json").write_text(
        json.dumps(
            {
                "body": "1" * 64,
                "etag": '"abc"',
                "last_modified": "Mon, 01 Dec 2026 00:00:00 GMT",
            }
        )
    )
    bodies = directory / "bodies"
    bodies.mkdir()
    (bodies / ("1" * 64 + ".xml")).write_bytes(b"old")
    seen = {}

    def fake_urlopen(request, timeout):
        seen["etag"] = request.get_header("If-none-match")
        seen["last_modified"] = request.get_header("If-modified-since")
        raise urllib.error.HTTPError(
            request.full_url,
            304,
            "Not Modified",
            {"ETag": '"abc"'},
            None,
        )

    monkeypatch.setattr(host.urllib.request, "urlopen", fake_urlopen)
    host.fetch_source(cfg.settings, item_source, now())
    assert seen["etag"] == '"abc"'
    assert seen["last_modified"] == "Mon, 01 Dec 2026 00:00:00 GMT"
    latest = json.loads((directory / "latest.json").read_text())
    assert latest["status"] == 304
    meta = json.loads((bodies / ("1" * 64 + ".json")).read_text())
    assert meta["confirmed_at"] == host.utc_text(now())
