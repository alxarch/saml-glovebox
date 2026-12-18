"""Tests of the publication artifacts and the three publication scripts."""

from __future__ import annotations

import asyncio
import base64
import importlib.util
import json
import sys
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


def test_prepare_fetch_conditional_and_redirects(tmp_path, monkeypatch):
    monkeypatch.setattr(prepare, "public_host", lambda hostname: None)
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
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
    assert seen[0][0] == "https://example.org/redirect"
    assert seen[1][0] == "https://example.org/body.xml"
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
    assert value["mode"] == "feed"
    assert value["feed"]["input_dir"] == str(tmp_path / "downloads")
    assert value["store"] == {"dir": str(tmp_path / "cas")}
    sources = value["feed"]["sources"]
    assert sources["file:///srv/local.xml"] == {
        "mode": "configured",
        "require_valid_until": False,
    }
    entry = sources["https://feed.example.org/feed.xml"]
    assert entry["mode"] == "signature" and entry["require_valid_until"] is True
    (certificate,) = entry["certificates"]
    assert Path(certificate).read_text() == signed.certificates[0]
    assert prepare.feed_command(settings, path) == [
        "saml-glovebox",
        "feed",
        "jsonrpc",
        "--settings",
        str(path),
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
            descriptors=0,
            descriptors_sha256="3" * 64,
        ),
    )
    (bundle / "descriptors.jsonl").write_text("")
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

    def fake_sign(cfg, channel_value, item, manifest_id, moment, pool):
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
    assert publish.write_release(
        settings, channel, selected_items, {"expired": 2}, verified, now(), None
    )
    assert not publish.write_release(
        settings, channel, selected_items, {"expired": 2}, verified, now(), None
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
