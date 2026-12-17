"""Tests of `saml-glovebox feed verify` and `saml-glovebox publish`: SPECIFICATION.md, section 13.5.

The feeds are signed with the xmlsec1 command of Debian, a different build than the
libraries of saml-glovebox. Each published file is read back by a saml-glovebox process with
`metadata.trust: signed` and the publisher certificate.
"""

import base64
import fcntl
import hashlib
import json
import os
import subprocess
import tempfile
import time
import types
import unittest
import xml.etree.ElementTree

import saml
import schema
from harness import (
    BINDING_POST,
    BINDING_REDIRECT,
    DIRECTORY,
    EXECUTABLE,
    Process,
    default_options,
    idp_role,
    key,
    key_descriptor,
    schema_path,
    sp_role,
)

MD = "urn:oasis:names:tc:SAML:2.0:metadata"
BINDING_ARTIFACT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact"
DS = "http://www.w3.org/2000/09/xmldsig#"
MDRPI = "urn:oasis:names:tc:SAML:metadata:rpi"
ENTITIES = "urn:oasis:names:tc:SAML:2.0:metadata:EntitiesDescriptor"
SCHEMA = schema_path("publish-request.schema.json")
FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
FEED = "https://feed.example.org/feed.xml"
OTHER = "https://other.example.org/feed.xml"
EXIT_OK = 0
EXIT_INPUT = 2
EXIT_LOCKED = 3
EXIT_PARTIAL = 4
EXIT_REFUSED = 5


def utc(offset_seconds=0):
    return time.strftime(
        "%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + offset_seconds)
    )


def entity(entity_id, attributes="", extensions="", before_roles=""):
    """An md:EntityDescriptor of an identity provider, with no namespace declarations."""
    peer = key("feed-peer")
    content = ""
    if extensions:
        content = f"<md:Extensions>{extensions}</md:Extensions>"
    return (
        f'<md:EntityDescriptor entityID="{entity_id}"{attributes}>{before_roles}{content}'
        f"{idp_role(key_descriptor(peer.certificate))}</md:EntityDescriptor>"
    )


def feed(entities, valid_until=None, extensions=""):
    """A feed with a signature template on its root (an empty reference URI)."""
    if valid_until is None:
        valid_until = utc(5 * 86400)
    extensions_xml = (
        f"<md:Extensions>{extensions}</md:Extensions>" if extensions else ""
    )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<md:EntitiesDescriptor xmlns:md="{MD}" xmlns:ds="{DS}" xmlns:mdrpi="{MDRPI}"'
        f' Name="test" validUntil="{valid_until}">'
        f'{saml.signature_template("x", uri="")}{extensions_xml}{"".join(entities)}'
        "</md:EntitiesDescriptor>\n"
    )


def unsigned(entities):
    return (
        f'<md:EntitiesDescriptor xmlns:md="{MD}" xmlns:ds="{DS}">{"".join(entities)}'
        "</md:EntitiesDescriptor>"
    ).encode()


def signed(text, signer="feed-signer"):
    return saml.sign_node(text, key(signer), ENTITIES).encode()


def pem(name):
    with open(key(name).path.replace(".key", ".crt")) as file:
        return file.read()


def parse_log(stderr):
    lines = []
    for line in stderr.splitlines():
        try:
            lines.append(json.loads(line))
        except ValueError:
            lines.append({"text": line})
    return lines


def events(lines, name):
    return [line for line in lines if line.get("event") == name]


def publication_id(text):
    """The publicationId of the MDRPI PublicationInfo of a published descriptor."""
    root = xml.etree.ElementTree.fromstring(text)
    info = root.find(f"{{{MD}}}Extensions/{{{MDRPI}}}PublicationInfo")
    return None if info is None else info.get("publicationId")


class Workspace:
    """The downloads, the verified directory, the output and a request, for one test."""

    def __init__(self):
        self.root = tempfile.mkdtemp(prefix="publish-", dir=DIRECTORY)
        self.downloads = os.path.join(self.root, "downloads")
        self.verified = os.path.join(self.root, "verified")
        self.out = os.path.join(self.root, "out")
        for path in (self.downloads, self.verified, self.out):
            os.makedirs(path)
        self.publisher = key("publisher")
        self.sources = {}
        self.channels = {"default": []}
        self.assets_base_urls = {}
        self.bodies = {}
        self.settings = {
            "valid_for_seconds": 4 * 86400,
            "republish_before_seconds": 3 * 86400,
            "keep_manifests": 3,
            "mdrpi": None,
        }

    def add_source(self, url, mode="signature", channel="default", priority=0, omit=()):
        if mode == "signature":
            trust = {
                "mode": "signature",
                "certificates": [pem("feed-signer")],
                "require_valid_until": True,
            }
        else:
            trust = {"mode": "configured", "require_valid_until": False}
        self.sources[url] = {
            "url": url,
            "trust": trust,
            "max_validity_seconds": 28 * 86400,
            "max_stale_seconds": 7 * 86400,
        }
        self.channels.setdefault(channel, []).append(
            {"url": url, "priority": priority, "omit": list(omit)}
        )

    def add_body(self, url, body, confirmed_offset=0, name=None):
        """Stores a body of the source `url` as the host does. Returns its path."""
        directory = os.path.join(
            self.downloads, hashlib.sha256(url.encode()).hexdigest()
        )
        bodies = os.path.join(directory, "bodies")
        os.makedirs(bodies, exist_ok=True)
        with open(os.path.join(directory, "source.json"), "w") as file:
            json.dump({"url": url}, file)
        sha256 = name or hashlib.sha256(body).hexdigest()
        path = os.path.join(bodies, sha256 + ".xml")
        with open(path, "wb") as file:
            file.write(body)
        when = utc(confirmed_offset)
        with open(os.path.join(bodies, sha256 + ".json"), "w") as file:
            json.dump(
                {"size": len(body), "fetched_at": when, "confirmed_at": when}, file
            )
        self.bodies.setdefault(url, []).append((confirmed_offset, path))
        return path

    def request(self):
        return {
            "version": 1,
            "settings": self.settings,
            "sources": list(self.sources.values()),
            "channels": [
                {
                    "name": name,
                    "sources": sources,
                    "assets_base_url": self.assets_base_urls.get(name),
                }
                for name, sources in self.channels.items()
                if sources
            ],
        }

    def write_request(self, request=None):
        path = os.path.join(self.root, "request.json")
        with open(path, "w") as file:
            if isinstance(request, str):
                file.write(request)
            else:
                json.dump(request if request is not None else self.request(), file)
        return path

    def command(self, arguments, executable=EXECUTABLE):
        result = subprocess.run(
            [executable, *arguments],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        return result.returncode, parse_log(result.stderr)

    def verify(self, url, body, request=None, extra=(), executable=EXECUTABLE):
        return self.command(
            [
                "feed",
                "verify",
                "--request",
                self.write_request(request),
                "--url",
                url,
                "--body",
                body,
                "--verified",
                self.verified,
                *extra,
            ],
            executable,
        )

    def verify_all(self):
        """Stage A as the host runs it: the newest body of each source, then the older
        ones while a body is refused. Returns the log lines."""
        lines = []
        for url, bodies in self.bodies.items():
            for _, path in sorted(bodies, reverse=True):
                status, log = self.verify(url, path)
                lines += log
                if status != EXIT_REFUSED:
                    break
        return lines

    def publish_arguments(self, request=None, channels=(), extra=()):
        arguments = [
            "publish",
            "--request",
            self.write_request(request),
            "--downloads",
            self.downloads,
            "--verified",
            self.verified,
            "--key",
            self.publisher.path,
            "--certificate",
            self.publisher.path.replace(".key", ".crt"),
            "--out",
            self.out,
            *extra,
        ]
        for channel in channels:
            arguments += ["--channel", channel]
        return arguments

    def publish(self, request=None, channels=(), extra=(), executable=EXECUTABLE):
        return self.command(
            self.publish_arguments(request, channels, extra), executable
        )

    def run(self):
        """Stage A and stage B. Returns (status of stage B, log lines of both)."""
        verify_lines = self.verify_all()
        status, lines = self.publish()
        return status, verify_lines + lines

    def entities(self, channel="default"):
        return os.path.join(self.out, channel, "current", "entities")

    def published(self, entity_id, channel="default"):
        name = hashlib.sha1(entity_id.encode()).hexdigest() + ".xml"
        path = os.path.join(self.entities(channel), name)
        if not os.path.exists(path):
            return None
        with open(path, "rb") as file:
            return file.read()

    def facts(self, entity_id, channel="default"):
        """entities/<sha1>.json of the entity, or None."""
        name = hashlib.sha1(entity_id.encode()).hexdigest() + ".json"
        path = os.path.join(self.entities(channel), name)
        if not os.path.exists(path):
            return None
        with open(path) as file:
            return json.load(file)

    def entity_file_problems(self, channel="default"):
        """The places where a JSON file of the current manifest does not agree with
        entity.schema.json, and the descriptors with no JSON file."""
        found = []
        names = os.listdir(self.entities(channel))
        for name in names:
            if name.endswith(".xml") and name[:-4] + ".json" not in names:
                found.append(f"{name} has no JSON file")
            if name.endswith(".json"):
                with open(os.path.join(self.entities(channel), name)) as file:
                    value = json.load(file)
                found += schema.problems(
                    value, schema.ENTITY_SCHEMA, name, schema.ENTITY_SCHEMA
                )
        return found

    def logos(self, channel="default"):
        """The lines of logos.jsonl of the current manifest."""
        with open(os.path.join(self.out, channel, "current", "logos.jsonl")) as file:
            return [json.loads(line) for line in file if line.strip()]

    def manifest(self, channel="default"):
        with open(os.path.join(self.out, channel, "current", "manifest.json")) as file:
            return json.load(file)

    def manifest_entities(self, channel="default"):
        with open(os.path.join(self.out, channel, "current", "entities.jsonl")) as file:
            return [json.loads(line) for line in file if line.strip()]

    def describe(self, entity_id, channel="default"):
        """metadata.describe of a process that trusts only the publisher certificate."""
        options = default_options()
        index = options.index("--metadata-dir")
        options[index + 1] = self.entities(channel)
        options += [
            "--metadata-trust-certificate",
            self.publisher.path.replace(".key", ".crt"),
        ]
        with Process(*options, entity=False) as process:
            return process.request(
                "metadata.describe", {"entity": entity_id, "role": "idp"}
            )


class SchemaTest(unittest.TestCase):
    def test_the_schema_command_gives_the_file(self):
        result = subprocess.run(
            [EXECUTABLE, "schema", "publish-request"], capture_output=True, check=False
        )
        self.assertEqual(result.returncode, 0)
        with open(SCHEMA, "rb") as file:
            self.assertEqual(result.stdout, file.read())


class CommandLineTest(unittest.TestCase):
    def setUp(self):
        self.work = Workspace()
        self.work.add_source(FEED)
        self.body = self.work.add_body(FEED, signed(feed([entity(saml.IDP)])))

    def test_now_is_an_option(self):
        status, log = self.work.verify(FEED, self.body, extra=("--now", utc()))
        self.assertEqual(status, EXIT_OK, log)
        result = subprocess.run(
            [EXECUTABLE, "feed", "verify", "--help"],
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"--now", result.stdout)
        result = subprocess.run(
            [EXECUTABLE, "publish", "--help"], capture_output=True, check=False
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"--now", result.stdout)

    def test_an_option_two_times_is_refused(self):
        path = self.work.write_request()
        status, _ = self.work.command(
            [
                "feed",
                "verify",
                "--request",
                path,
                "--request",
                path,
                "--url",
                FEED,
                "--body",
                self.body,
                "--verified",
                self.work.verified,
            ]
        )
        self.assertEqual(status, EXIT_INPUT)

    def test_an_unknown_option_is_refused(self):
        status, _ = self.work.publish(extra=("--force", "yes"))
        self.assertEqual(status, EXIT_INPUT)

    def test_a_url_that_is_not_a_source(self):
        status, _ = self.work.verify(OTHER, self.body)
        self.assertEqual(status, EXIT_INPUT)


class RequestTest(unittest.TestCase):
    def setUp(self):
        self.work = Workspace()
        self.work.add_source(FEED)
        self.body = self.work.add_body(FEED, signed(feed([entity(saml.IDP)])))

    def refused(self, request):
        status, lines = self.work.verify(FEED, self.body, request=request)
        self.assertEqual(status, EXIT_INPUT, lines)

    def refusal_text(self, request):
        """The text of stderr for a request that is refused."""
        status, lines = self.work.verify(FEED, self.body, request=request)
        self.assertEqual(status, EXIT_INPUT, lines)
        text = "\n".join(line.get("text", json.dumps(line)) for line in lines)
        # A file is not a parameter of a method: the text names the file.
        self.assertNotIn("parameter", text)
        return text

    def request_path(self):
        return os.path.join(self.work.root, "request.json")

    def test_unknown_member(self):
        request = self.work.request()
        request["extra"] = 1
        self.refused(request)

    def test_text_of_a_file_that_is_not_json(self):
        text = self.refusal_text('{"version": 1,')
        self.assertIn(f"the file {self.request_path()} is not JSON", text)

    def test_text_of_an_unknown_member(self):
        request = self.work.request()
        request["settings"]["extra"] = 1
        text = self.refusal_text(request)
        self.assertIn(
            f"the file {self.request_path()} has a member that it must not have"
            " at settings: extra",
            text,
        )

    def test_text_of_a_missing_member(self):
        request = self.work.request()
        del request["settings"]["keep_manifests"]
        text = self.refusal_text(request)
        self.assertIn(
            f"the file {self.request_path()} has no member keep_manifests at settings",
            text,
        )

    def test_text_of_a_value_out_of_range(self):
        request = self.work.request()
        request["settings"]["keep_manifests"] = 0
        text = self.refusal_text(request)
        self.assertIn(
            f"the file {self.request_path()} has a value that is not correct"
            " at settings.keep_manifests: the number is out of range",
            text,
        )

    def test_text_of_a_value_of_a_wrong_type(self):
        request = self.work.request()
        request["sources"][0]["max_stale_seconds"] = "a day"
        text = self.refusal_text(request)
        self.assertIn(
            f"the file {self.request_path()} has a value that is not correct"
            " at sources.max_stale_seconds: the value must be an integer",
            text,
        )

    def test_duplicate_member(self):
        self.refused('{"version": 1, "version": 1}')

    def test_signature_without_a_certificate(self):
        request = self.work.request()
        request["sources"][0]["trust"]["certificates"] = []
        self.refused(request)

    def test_configured_with_a_certificate(self):
        request = self.work.request()
        request["sources"][0]["trust"]["mode"] = "configured"
        self.refused(request)

    def test_a_duration_under_one_hour(self):
        request = self.work.request()
        request["sources"][0]["max_stale_seconds"] = 600
        self.refused(request)

    def test_a_channel_source_that_is_not_a_source(self):
        request = self.work.request()
        request["channels"][0]["sources"][0]["url"] = OTHER
        self.refused(request)

    def test_an_assets_base_url_that_is_not_permitted(self):
        for url in (
            "https://mdq.example.org/assets",
            "https://mdq.example.org/assets/?x=/",
            "https://mdq.example.org/a#b/",
            "ftp://mdq.example.org/assets/",
            "https:///assets/",
            "https://mdq.example.org/a b/",
        ):
            with self.subTest(url=url):
                request = self.work.request()
                request["channels"][0]["assets_base_url"] = url
                self.refused(request)

    def test_a_channel_with_no_assets_base_url(self):
        request = self.work.request()
        del request["channels"][0]["assets_base_url"]
        self.refused(request)

    def test_republish_before_not_smaller_than_valid_for(self):
        request = self.work.request()
        settings = request["settings"]
        settings["republish_before_seconds"] = settings["valid_for_seconds"]
        self.refused(request)

    def test_a_certificate_that_is_not_pem(self):
        request = self.work.request()
        request["sources"][0]["trust"]["certificates"] = [
            "-----BEGIN CERTIFICATE-----\nAAAA\n"
        ]
        self.refused(request)


class VerifyTest(unittest.TestCase):
    def test_a_body_is_verified_one_time(self):
        work = Workspace()
        work.add_source(FEED)
        body = work.add_body(FEED, signed(feed([entity(saml.IDP)])))
        status, lines = work.verify(FEED, body)
        self.assertEqual(status, EXIT_OK, lines)
        self.assertTrue(events(lines, "body_verified"))
        sha256 = os.path.basename(body)[:64]
        with open(os.path.join(work.verified, sha256, "verified.json")) as file:
            verified = json.load(file)
        self.assertEqual(verified["url"], FEED)
        self.assertEqual(verified["entities"], 1)
        status, lines = work.verify(FEED, body)
        self.assertEqual(status, EXIT_OK)
        self.assertTrue(events(lines, "already_verified"))

    def test_a_new_pinned_certificate_verifies_again(self):
        work = Workspace()
        work.add_source(FEED)
        body = work.add_body(FEED, signed(feed([entity(saml.IDP)])))
        self.assertEqual(work.verify(FEED, body)[0], EXIT_OK)
        request = work.request()
        request["sources"][0]["trust"]["certificates"].append(pem("other-signer"))
        status, lines = work.verify(FEED, body, request=request)
        self.assertEqual(status, EXIT_OK, lines)
        self.assertTrue(events(lines, "body_verified"))

    def test_a_refused_body_is_refused_one_time(self):
        work = Workspace()
        work.add_source(FEED)
        body = work.add_body(FEED, signed(feed([entity(saml.IDP)]), signer="stranger"))
        status, lines = work.verify(FEED, body)
        self.assertEqual(status, EXIT_REFUSED, lines)
        sha256 = os.path.basename(body)[:64]
        self.assertTrue(
            os.path.exists(os.path.join(work.verified, sha256 + ".refused.json"))
        )
        status, lines = work.verify(FEED, body)
        self.assertEqual(status, EXIT_REFUSED)
        self.assertTrue(events(lines, "already_refused"))


class PublishTest(unittest.TestCase):
    def test_a_signed_feed_is_published_and_the_process_accepts_it(self):
        work = Workspace()
        work.add_source(FEED)
        work.add_body(
            FEED, signed(feed([entity(saml.IDP), entity("https://idp2.example.org/")]))
        )
        status, lines = work.run()
        self.assertEqual(status, EXIT_OK, lines)
        names = os.listdir(work.entities())
        self.assertEqual(len([name for name in names if name.endswith(".xml")]), 2)
        self.assertEqual(len([name for name in names if name.endswith(".json")]), 2)
        self.assertEqual(work.entity_file_problems(), [])
        response = work.describe(saml.IDP)
        self.assertIn("result", response, response)
        self.assertEqual(response["result"]["entity_id"], saml.IDP)
        manifest = work.manifest()
        self.assertEqual(manifest["sources"][0]["url"], FEED)
        self.assertEqual(manifest["entities"], 2)
        lines = work.manifest_entities()
        self.assertEqual(
            {line[0] for line in lines}, {saml.IDP, "https://idp2.example.org/"}
        )
        self.assertEqual({line[1] for line in lines}, {0})
        self.assertTrue(os.path.islink(os.path.join(work.out, "default", "current")))

    def test_a_body_that_stage_a_did_not_verify_is_not_published(self):
        work = Workspace()
        work.add_source(FEED)
        work.add_body(FEED, signed(feed([entity(saml.IDP)])))
        status, lines = work.publish()
        self.assertEqual(status, EXIT_PARTIAL, lines)
        self.assertTrue(events(lines, "channel_not_published"))

    def test_the_published_file_has_the_changes(self):
        work = Workspace()
        work.add_source(FEED)
        group = (
            '<md:EntitiesDescriptor Name="group" validUntil="{}">'
            "<md:Extensions><mdrpi:RegistrationInfo registrationAuthority="
            '"https://ra.example.org/"/></md:Extensions>{}</md:EntitiesDescriptor>'
        )
        inner = entity(
            saml.IDP,
            attributes=' cacheDuration="PT1H"',
            before_roles=saml.fake_signature("y", uri=""),
        ).replace("<md:IDPSSODescriptor", "<!-- a comment --><md:IDPSSODescriptor")
        group_valid_until = utc(2 * 86400)
        work.add_body(FEED, signed(feed([group.format(group_valid_until, inner)])))
        status, lines = work.run()
        self.assertEqual(status, EXIT_OK, lines)
        text = work.published(saml.IDP).decode()
        self.assertNotIn("a comment", text)
        self.assertNotIn("cacheDuration", text)
        self.assertIn('registrationAuthority="https://ra.example.org/"', text)
        root = xml.etree.ElementTree.fromstring(text.encode())
        self.assertEqual(root.get("validUntil"), group_valid_until)
        signatures = root.findall(f"{{{DS}}}Signature")
        self.assertEqual(len(signatures), 1)
        self.assertIs(list(root)[0], signatures[0])
        self.assertIn("result", work.describe(saml.IDP))

    def test_mdrpi_adds_publication_info_and_path(self):
        work = Workspace()
        work.settings["mdrpi"] = {"publisher": "https://mdq.example.org/"}
        work.add_source(FEED)
        publication = (
            '<mdrpi:PublicationInfo publisher="https://fed.example.org/"'
            ' creationInstant="2026-12-01T00:00:00Z"/>'
        )
        work.add_body(FEED, signed(feed([entity(saml.IDP)], extensions=publication)))
        status, lines = work.run()
        self.assertEqual(status, EXIT_OK, lines)
        root = xml.etree.ElementTree.fromstring(work.published(saml.IDP))
        info = root.find(f"{{{MD}}}Extensions/{{{MDRPI}}}PublicationInfo")
        self.assertEqual(info.get("publisher"), "https://mdq.example.org/")
        self.assertEqual(info.get("publicationId"), work.manifest()["manifest_id"])
        path = root.findall(
            f"{{{MD}}}Extensions/{{{MDRPI}}}PublicationPath/{{{MDRPI}}}Publication"
        )
        self.assertEqual(
            [p.get("publisher") for p in path], ["https://fed.example.org/"]
        )

    def test_a_configured_source_needs_no_signature(self):
        work = Workspace()
        work.add_source(FEED, mode="configured")
        work.add_body(FEED, unsigned([entity(saml.IDP)]))
        status, lines = work.run()
        self.assertEqual(status, EXIT_OK, lines)
        self.assertIn("result", work.describe(saml.IDP))

    def test_publisher_certificate_must_be_valid_at_the_run_time(self):
        for name in ["expired", "notyet"]:
            with self.subTest(name=name):
                work = Workspace()
                work.add_source(FEED)
                work.add_body(FEED, unsigned([entity(saml.IDP)]))
                work.publisher = types.SimpleNamespace(
                    path=os.path.join(FIXTURES, name + ".key")
                )
                status, lines = work.publish()
                self.assertEqual(status, EXIT_INPUT, lines)
                self.assertTrue(
                    any(
                        "the publisher certificate is not valid at the time of the run"
                        in line.get("text", "")
                        for line in lines
                    ),
                    lines,
                )
                self.assertFalse(
                    os.path.exists(os.path.join(work.out, "default", "current"))
                )

    def test_selection_by_priority_and_omit(self):
        work = Workspace()
        work.add_source(FEED, mode="configured", priority=0)
        work.add_source(
            OTHER, mode="configured", priority=10, omit=["https://omitted.example.org/"]
        )
        low = entity(saml.IDP, attributes=' ID="low"')
        high = entity(saml.IDP, attributes=' ID="high"')
        work.add_body(FEED, unsigned([low, entity("https://omitted.example.org/")]))
        work.add_body(OTHER, unsigned([high, entity("https://omitted.example.org/")]))
        status, lines = work.run()
        self.assertEqual(status, EXIT_OK, lines)
        self.assertIn(b'ID="high"', work.published(saml.IDP))
        # The omit list of OTHER names the entity; FEED still gives it.
        self.assertIsNotNone(work.published("https://omitted.example.org/"))


class RefusalTest(unittest.TestCase):
    def setUp(self):
        self.work = Workspace()
        self.work.add_source(FEED)

    def failed(self):
        status, lines = self.work.run()
        self.assertEqual(status, EXIT_PARTIAL, lines)
        self.assertFalse(
            os.path.exists(os.path.join(self.work.out, "default", "current"))
        )
        self.assertTrue(events(lines, "channel_not_published"), lines)
        return lines

    def refusal_details(self, lines):
        return [line.get("detail") for line in events(lines, "body_refused")]

    def test_a_signature_of_a_key_that_is_not_pinned(self):
        self.work.add_body(FEED, signed(feed([entity(saml.IDP)]), signer="stranger"))
        self.assertEqual(self.refusal_details(self.failed()), ["invalid"])

    def test_no_signature(self):
        text = feed([entity(saml.IDP)]).replace(
            saml.signature_template("x", uri=""), ""
        )
        self.work.add_body(FEED, text.encode())
        self.assertEqual(self.refusal_details(self.failed()), ["missing"])

    def test_a_changed_signed_feed(self):
        body = signed(feed([entity(saml.IDP)])).replace(
            b"idp.example.org", b"idp.example.com"
        )
        self.work.add_body(FEED, body)
        self.assertEqual(self.refusal_details(self.failed()), ["invalid"])

    def test_an_expired_feed(self):
        self.work.add_body(FEED, signed(feed([entity(saml.IDP)], valid_until=utc(-60))))
        self.assertEqual(self.refusal_details(self.failed()), ["valid_until"])

    def test_a_validity_that_is_too_long(self):
        self.work.add_body(
            FEED, signed(feed([entity(saml.IDP)], valid_until=utc(60 * 86400)))
        )
        self.assertEqual(self.refusal_details(self.failed()), ["valid_until"])

    def test_a_doctype(self):
        body = signed(feed([entity(saml.IDP)])).replace(
            b"<md:EntitiesDescriptor",
            b'<!DOCTYPE x [<!ENTITY a "b">]><md:EntitiesDescriptor',
            1,
        )
        self.work.add_body(FEED, body)
        self.assertEqual(self.refusal_details(self.failed()), ["doctype"])

    def test_a_nul_byte(self):
        self.work.add_body(FEED, signed(feed([entity(saml.IDP)])) + b"\0")
        self.assertEqual(self.refusal_details(self.failed()), ["encoding"])

    def test_bytes_that_are_not_those_of_the_name(self):
        self.work.add_body(FEED, signed(feed([entity(saml.IDP)])), name="0" * 64)
        self.assertEqual(self.refusal_details(self.failed()), ["body_hash"])

    def test_too_many_tags(self):
        many = "<md:Extensions>" + "<x/>" * 1300001 + "</md:Extensions>"
        self.work.add_body(FEED, feed([entity(saml.IDP, extensions=many)]).encode())
        self.assertEqual(self.refusal_details(self.failed()), ["too_many_elements"])

    def test_an_old_body_after_max_stale(self):
        self.work.add_body(
            FEED, signed(feed([entity(saml.IDP)])), confirmed_offset=-8 * 86400
        )
        self.failed()


class BodiesTest(unittest.TestCase):
    def test_an_older_body_when_the_newest_is_refused(self):
        work = Workspace()
        work.add_source(FEED)
        work.add_body(FEED, signed(feed([entity(saml.IDP)])), confirmed_offset=-3600)
        work.add_body(FEED, signed(feed([entity(saml.IDP)]), signer="stranger"))
        status, lines = work.run()
        self.assertEqual(status, EXIT_OK, lines)
        self.assertEqual(len(events(lines, "older_body")), 1)
        self.assertFalse(work.manifest()["sources"][0]["newest"])

    def test_one_failed_source_keeps_its_channel_and_not_the_others(self):
        work = Workspace()
        work.add_source(FEED)
        work.add_source(OTHER, mode="configured", channel="other")
        work.add_body(FEED, signed(feed([entity(saml.IDP)]), signer="stranger"))
        work.add_body(OTHER, unsigned([entity(saml.IDP)]))
        status, lines = work.run()
        self.assertEqual(status, EXIT_PARTIAL, lines)
        self.assertIsNone(work.published(saml.IDP, "default"))
        self.assertIsNotNone(work.published(saml.IDP, "other"))


class RunTest(unittest.TestCase):
    def test_a_second_run_with_no_change_does_nothing(self):
        work = Workspace()
        work.add_source(FEED)
        work.add_body(FEED, signed(feed([entity(saml.IDP)])))
        self.assertEqual(work.run()[0], EXIT_OK)
        status, lines = work.run()
        self.assertEqual(status, EXIT_OK, lines)
        end = events(lines, "publish_end")[0]
        self.assertEqual(end["channel.default"], "current")
        self.assertTrue(events(lines, "already_verified"))
        manifests = os.listdir(os.path.join(work.out, "default", "manifests"))
        self.assertEqual(len(manifests), 1)

    def test_a_new_body_signs_only_the_changed_descriptor(self):
        work = Workspace()
        work.add_source(FEED)
        same = entity("https://same.example.org/")
        work.add_body(
            FEED, signed(feed([same, entity(saml.IDP)])), confirmed_offset=-60
        )
        self.assertEqual(work.run()[0], EXIT_OK)
        changed = entity(saml.IDP, attributes=' ID="changed"')
        work.add_body(FEED, signed(feed([same, changed])))
        status, lines = work.run()
        self.assertEqual(status, EXIT_OK, lines)
        self.assertEqual(events(lines, "channel_published")[0]["signatures"], 1)
        self.assertIn(b'ID="changed"', work.published(saml.IDP))

    def test_a_new_signature_replaces_a_signed_file_that_is_not_reusable(self):
        work = Workspace()
        work.settings["mdrpi"] = {"publisher": "https://mdq.example.org/"}
        work.add_source(FEED)
        # The validUntil of the feed caps the selected validUntil below the renewal time, so
        # the next run signs the descriptor again with the same validUntil.
        work.add_body(
            FEED,
            signed(feed([entity(saml.IDP)], valid_until=utc(2 * 86400))),
        )
        status, lines = work.run()
        self.assertEqual(status, EXIT_OK, lines)
        first = work.manifest()["manifest_id"]
        self.assertEqual(publication_id(work.published(saml.IDP)), first)
        status, lines = work.run()
        self.assertEqual(status, EXIT_OK, lines)
        self.assertEqual(events(lines, "channel_published")[0]["signatures"], 1)
        second = work.manifest()["manifest_id"]
        self.assertNotEqual(second, first)
        # The file that the manifest references is the new signature, not the old file of
        # the same name that was not reusable.
        self.assertEqual(publication_id(work.published(saml.IDP)), second)

    def test_two_channels_share_one_signature(self):
        work = Workspace()
        work.add_source(FEED)
        work.channels["copy"] = [{"url": FEED, "priority": 0, "omit": []}]
        work.add_body(FEED, signed(feed([entity(saml.IDP)])))
        status, lines = work.run()
        self.assertEqual(status, EXIT_OK, lines)
        counts = [line["signatures"] for line in events(lines, "channel_published")]
        self.assertEqual(sorted(counts), [0, 1])
        name = os.listdir(work.entities())[0]
        self.assertEqual(os.stat(os.path.join(work.entities(), name)).st_nlink, 3)

    def test_two_processes_for_two_channels_sign_one_time(self):
        work = Workspace()
        work.add_source(FEED)
        work.channels["copy"] = [{"url": FEED, "priority": 0, "omit": []}]
        entities = [entity(f"https://idp{i}.example.org/") for i in range(30)]
        work.add_body(FEED, signed(feed(entities)))
        work.verify_all()
        processes = [
            subprocess.Popen(
                [EXECUTABLE, *work.publish_arguments(channels=[channel])],
                stderr=subprocess.PIPE,
                text=True,
            )
            for channel in ("default", "copy")
        ]
        signatures = 0
        for process in processes:
            _, stderr = process.communicate(timeout=120)
            self.assertEqual(process.returncode, EXIT_OK, stderr)
            for line in events(parse_log(stderr), "channel_published"):
                signatures += line["signatures"]
        self.assertEqual(signatures, 30)
        self.assertEqual(len(os.listdir(os.path.join(work.out, "store"))), 30)

    def test_a_new_publisher_key_signs_each_descriptor_again(self):
        work = Workspace()
        work.add_source(FEED)
        work.add_body(
            FEED, signed(feed([entity(saml.IDP), entity("https://b.example.org/")]))
        )
        self.assertEqual(work.run()[0], EXIT_OK)
        first = work.manifest()["signing_inputs"]["certificate_sha256"]
        work.publisher = key("publisher-2")
        status, lines = work.run()
        self.assertEqual(status, EXIT_OK, lines)
        self.assertEqual(events(lines, "channel_published")[0]["signatures"], 2)
        self.assertNotEqual(
            work.manifest()["signing_inputs"]["certificate_sha256"], first
        )
        self.assertIn("result", work.describe(saml.IDP))

    def test_a_descriptor_file_that_changed_after_stage_a_is_not_signed(self):
        work = Workspace()
        work.add_source(FEED)
        body = work.add_body(FEED, signed(feed([entity(saml.IDP)])))
        self.assertEqual(work.verify(FEED, body)[0], EXIT_OK)
        descriptors = os.path.join(
            work.verified, os.path.basename(body)[:64], "descriptors"
        )
        name = os.listdir(descriptors)[0]
        with open(os.path.join(descriptors, name), "rb") as file:
            text = file.read()
        with open(os.path.join(descriptors, name), "wb") as file:
            file.write(text.replace(b"idp.example.org/slo", b"evil.example.org/slo"))
        status, lines = work.publish()
        self.assertEqual(status, EXIT_OK, lines)
        skipped = events(lines, "descriptor_skipped")
        self.assertEqual([line["detail"] for line in skipped], ["descriptor_hash"])
        self.assertIsNone(work.published(saml.IDP))

    def test_an_entities_file_that_changed_after_stage_a_is_not_used(self):
        work = Workspace()
        work.add_source(FEED)
        body = work.add_body(FEED, signed(feed([entity(saml.IDP)])))
        self.assertEqual(work.verify(FEED, body)[0], EXIT_OK)
        path = os.path.join(
            work.verified, os.path.basename(body)[:64], "entities.jsonl"
        )
        with open(path, "a") as file:
            file.write('["https://evil.example.org/", "' + "0" * 64 + '", null]\n')
        status, lines = work.publish()
        self.assertEqual(status, EXIT_PARTIAL, lines)
        self.assertTrue(events(lines, "channel_not_published"))
        self.assertIsNone(work.published(saml.IDP))

    def test_a_held_channel_lock(self):
        work = Workspace()
        work.add_source(FEED)
        work.add_body(FEED, signed(feed([entity(saml.IDP)])))
        work.verify_all()
        os.makedirs(os.path.join(work.out, "default"))
        with open(os.path.join(work.out, "default", ".lock"), "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            status, _ = work.publish()
        self.assertEqual(status, EXIT_LOCKED)

    def test_old_manifests_and_store_files_are_removed(self):
        work = Workspace()
        work.settings["keep_manifests"] = 1
        work.add_source(FEED)
        for i in range(3):
            path = work.add_body(
                FEED,
                signed(feed([entity(saml.IDP, attributes=f' ID="v{i}"')])),
                confirmed_offset=i,
            )
            self.assertEqual(work.verify(FEED, path)[0], EXIT_OK)
            if i > 0:
                time.sleep(1.05)
            status, lines = work.publish()
            self.assertEqual(status, EXIT_OK, lines)
        self.assertEqual(
            len(os.listdir(os.path.join(work.out, "default", "manifests"))), 1
        )
        self.assertEqual(len(os.listdir(os.path.join(work.out, "store"))), 1)


MDUI = "urn:oasis:names:tc:SAML:metadata:ui"
MDATTR = "urn:oasis:names:tc:SAML:metadata:attribute"
SAML_ASSERTION = "urn:oasis:names:tc:SAML:2.0:assertion"
SHIBMD = "urn:mace:shibboleth:metadata:1.0"
IDPDISC = "urn:oasis:names:tc:SAML:profiles:SSO:idp-discovery-protocol"
FULL = "https://full.example.org/idp"
NAMEID_TRANSIENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"


def ui_info(content):
    return f'<mdui:UIInfo xmlns:mdui="{MDUI}">{content}</mdui:UIInfo>'


def full_idp():
    """An identity provider with each member of the JSON file, and with values that do not
    have their form next to each kind of value."""
    peer = key("feed-peer")
    entity_extensions = (
        '<mdrpi:RegistrationInfo registrationAuthority=" https://ra.example.org/ "/>'
        f'<mdattr:EntityAttributes xmlns:mdattr="{MDATTR}" xmlns:saml="{SAML_ASSERTION}">'
        '<saml:Attribute Name="http://macedir.org/entity-category">'
        "<saml:AttributeValue>http://refeds.org/category/research-and-scholarship"
        "</saml:AttributeValue></saml:Attribute>"
        '<saml:Attribute Name="http://macedir.org/entity-category-support">'
        "<saml:AttributeValue> https://refeds.org/category/code-of-conduct/v2 "
        "</saml:AttributeValue><saml:AttributeValue/></saml:Attribute>"
        '<saml:Attribute Name="http://macedir.org/entity-category">'
        "<saml:AttributeValue>http://refeds.org/category/hide-from-discovery"
        "</saml:AttributeValue></saml:Attribute>"
        "<saml:Attribute><saml:AttributeValue>no name</saml:AttributeValue></saml:Attribute>"
        '<saml:Attribute Name="urn:example:no-value"/>'
        "</mdattr:EntityAttributes>"
    )
    role_extensions = (
        f'<shibmd:Scope xmlns:shibmd="{SHIBMD}" regexp="false">example.org</shibmd:Scope>'
        f'<shibmd:Scope xmlns:shibmd="{SHIBMD}" regexp="true">^.*\\.example\\.org$</shibmd:Scope>'
        f'<shibmd:Scope xmlns:shibmd="{SHIBMD}"> </shibmd:Scope>'
        + ui_info(
            '<mdui:DisplayName xml:lang="en">Åbo Akademi University</mdui:DisplayName>'
            '<mdui:DisplayName xml:lang="sv">Åbo Akademi</mdui:DisplayName>'
            '<mdui:DisplayName xml:lang="not a tag">Name</mdui:DisplayName>'
            '<mdui:DisplayName xml:lang="fi"> </mdui:DisplayName>'
            '<mdui:Description xml:lang="en-GB">A university in Turku</mdui:Description>'
            '<mdui:Keywords xml:lang="sv">ÅA research+lab +x</mdui:Keywords>'
            '<mdui:Keywords xml:lang="en">  </mdui:Keywords>'
            '<mdui:InformationURL xml:lang="en">https://www.example.org/en</mdui:InformationURL>'
            '<mdui:InformationURL xml:lang="sv">javascript:alert(1)</mdui:InformationURL>'
            '<mdui:PrivacyStatementURL xml:lang="en">https://www.example.org/privacy'
            "</mdui:PrivacyStatementURL>"
            '<mdui:Logo height="60" width="80">https://www.example.org/logo.png</mdui:Logo>'
            '<mdui:Logo height="x" width="0" xml:lang="en">data:image/png;base64,iVBO\n RW0K'
            "</mdui:Logo>"
            '<mdui:Logo height="16" width="16">data:image/svg+xml,&lt;svg/&gt;</mdui:Logo>'
            '<mdui:Logo height="16" width="16">javascript:alert(1)</mdui:Logo>'
        )
        + f'<mdui:DiscoHints xmlns:mdui="{MDUI}">'
        "<mdui:IPHint>192.0.2.0/24</mdui:IPHint><mdui:DomainHint>example.org</mdui:DomainHint>"
        "<mdui:GeolocationHint>geo:47.37328,8.531126</mdui:GeolocationHint>"
        "<mdui:DomainHint> </mdui:DomainHint></mdui:DiscoHints>"
    )
    role = (
        '<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
        f"<md:Extensions>{role_extensions}</md:Extensions>"
        f"{key_descriptor(peer.certificate)}"
        f'<md:SingleLogoutService Binding="{BINDING_POST}" Location="https://full.example.org/slo"'
        ' ResponseLocation="https://full.example.org/slo-response"/>'
        f"<md:NameIDFormat>{NAMEID_TRANSIENT}</md:NameIDFormat>"
        f'<md:SingleSignOnService Binding="{BINDING_REDIRECT}" Location="https://full.example.org/sso"'
        ' index="7" isDefault="1"/>'
        f'<md:SingleSignOnService Binding="{BINDING_POST}" Location="https://full.example.org/post"'
        ' ResponseLocation="not a url"/>'
        f'<md:SingleSignOnService Binding="{BINDING_POST}" Location="javascript:alert(1)"/>'
        '<md:SingleSignOnService Location="https://full.example.org/no-binding"/>'
        f'<md:SingleSignOnService Binding="{BINDING_ARTIFACT}"'
        ' Location="https://full.example.org/artifact"/>'
        f'<md:SingleSignOnService Binding="{BINDING_ARTIFACT}" Location="javascript:alert(1)"/>'
        "</md:IDPSSODescriptor>"
    )
    after_roles = (
        "<md:Organization>"
        '<md:OrganizationName xml:lang="en">Example University</md:OrganizationName>'
        '<md:OrganizationDisplayName xml:lang="en">Example</md:OrganizationDisplayName>'
        '<md:OrganizationURL xml:lang="en">https://www.example.org/</md:OrganizationURL>'
        '<md:OrganizationURL xml:lang="en">ftp://www.example.org/</md:OrganizationURL>'
        "</md:Organization>"
        '<md:ContactPerson contactType="technical"><md:GivenName>Ada</md:GivenName>'
        "<md:SurName>Lovelace</md:SurName><md:EmailAddress>mailto:ada@example.org"
        "</md:EmailAddress></md:ContactPerson>"
        '<md:ContactPerson contactType="nonsense"><md:GivenName> </md:GivenName>'
        "<md:EmailAddress>mailto:help@example.org</md:EmailAddress></md:ContactPerson>"
    )
    return (
        f'<md:EntityDescriptor entityID="{FULL}">'
        f"<md:Extensions>{entity_extensions}</md:Extensions>{role}{after_roles}"
        "</md:EntityDescriptor>"
    )


FULL_FACTS = {
    "version": 2,
    "protocol": "saml",
    "entity_id": FULL,
    "organization": {
        "names": [{"lang": "en", "text": "Example University"}],
        "display_names": [{"lang": "en", "text": "Example"}],
        "urls": [{"lang": "en", "url": "https://www.example.org/"}],
    },
    "contacts": [
        {
            "type": "technical",
            "given_name": "Ada",
            "sur_name": "Lovelace",
            "email_addresses": ["mailto:ada@example.org"],
        },
    ],
    "registration": {"authority": "https://ra.example.org/"},
    "entity_attributes": [
        {
            "name": "http://macedir.org/entity-category",
            "values": [
                {
                    "type": "text",
                    "text": "http://refeds.org/category/research-and-scholarship",
                }
            ],
        },
        {
            "name": "http://macedir.org/entity-category-support",
            "values": [
                {
                    "type": "text",
                    "text": "https://refeds.org/category/code-of-conduct/v2",
                },
                {"type": "text", "text": ""},
            ],
        },
        {
            "name": "http://macedir.org/entity-category",
            "values": [
                {
                    "type": "text",
                    "text": "http://refeds.org/category/hide-from-discovery",
                }
            ],
        },
    ],
    "idp": {
        "single_sign_on_services": [
            {"binding": "redirect", "location": "https://full.example.org/sso"},
            {"binding": "post", "location": "https://full.example.org/post"},
        ],
        "single_logout_services": [
            {
                "binding": "post",
                "location": "https://full.example.org/slo",
                "response_location": "https://full.example.org/slo-response",
            }
        ],
        "name_id_formats": [NAMEID_TRANSIENT],
        "ui_info": {
            "display_names": [
                {"lang": "en", "text": "Åbo Akademi University"},
                {"lang": "sv", "text": "Åbo Akademi"},
            ],
            "descriptions": [{"lang": "en-GB", "text": "A university in Turku"}],
            "keywords": [{"lang": "sv", "words": ["ÅA", "research lab"]}],
            "information_urls": [{"lang": "en", "url": "https://www.example.org/en"}],
            "privacy_statement_urls": [
                {"lang": "en", "url": "https://www.example.org/privacy"}
            ],
            "logos": [
                {
                    "url": "https://www.example.org/logo.png",
                    "width_pixels": 80,
                    "height_pixels": 60,
                },
            ],
        },
        "scopes": [
            {"match": "literal", "value": "example.org"},
            {"match": "regexp", "pattern": "^.*\\.example\\.org$"},
        ],
        "disco_hints": {
            "ip_hints": ["192.0.2.0/24"],
            "domain_hints": ["example.org"],
            "geolocation_hints": ["geo:47.37328,8.531126"],
        },
        "other_endpoints": [
            {
                "kind": "single_sign_on_service",
                "binding_uri": BINDING_ARTIFACT,
                "location": "https://full.example.org/artifact",
            }
        ],
    },
}


class EntityFileTest(unittest.TestCase):
    """entities/<sha1>.json: SPECIFICATION.md, section 13.5.9."""

    def publish(self, entities):
        work = Workspace()
        work.add_source(FEED)
        work.add_body(FEED, signed(feed(entities)))
        status, lines = work.run()
        self.assertEqual(status, EXIT_OK, lines)
        self.assertEqual(work.entity_file_problems(), [])
        return work

    def test_an_identity_provider_with_each_member(self):
        work = self.publish([full_idp()])
        self.maxDiff = None
        self.assertEqual(work.facts(FULL), FULL_FACTS)

    def test_a_service_provider_with_a_discovery_response(self):
        peer = key("feed-peer")
        extensions = (
            f'<idpdisc:DiscoveryResponse xmlns:idpdisc="{IDPDISC}" Binding="{IDPDISC}"'
            ' Location="https://sp.example.org/ds-return" index="1"/>'
            f'<idpdisc:DiscoveryResponse xmlns:idpdisc="{IDPDISC}" Binding="{IDPDISC}"'
            ' Location="javascript:alert(1)" index="2"/>'
            + ui_info('<mdui:DisplayName xml:lang="en">Example SP</mdui:DisplayName>')
        )
        sp = (
            f'<md:EntityDescriptor entityID="{saml.SP}">'
            f"{sp_role(key_descriptor(peer.certificate), extensions=extensions)}"
            "</md:EntityDescriptor>"
        )
        work = self.publish([sp])
        facts = work.facts(saml.SP)
        self.assertNotIn("idp", facts)
        self.assertEqual(
            facts["sp"]["discovery_responses"],
            {
                "default_index": 1,
                "endpoints": [
                    {"index": 1, "location": "https://sp.example.org/ds-return"}
                ],
            },
        )
        self.assertEqual(
            facts["sp"]["ui_info"]["display_names"],
            [{"lang": "en", "text": "Example SP"}],
        )
        self.assertEqual(
            facts["sp"]["assertion_consumer_services"],
            {
                "default_index": 0,
                "endpoints": [
                    {
                        "index": 0,
                        "binding": "post",
                        "location": "https://sp.example.org/acs",
                    }
                ],
            },
        )
        self.assertEqual(
            facts["sp"]["single_logout_services"],
            [{"binding": "redirect", "location": "https://sp.example.org/slo"}],
        )
        self.assertNotIn("scopes", facts["sp"])
        self.assertNotIn("disco_hints", facts["sp"])
        self.assertNotIn("other_endpoints", facts["sp"])
        self.assertNotIn("authn_requests_signed", facts["sp"])

    def test_the_default_index_is_the_default_of_the_process(self):
        # SAML Metadata 2.2.3: the first endpoint with isDefault true, else the first one
        # with no isDefault. An endpoint of another binding is in other_endpoints and is
        # never the default.
        peer = key("feed-peer")
        endpoints = (
            f'<md:AssertionConsumerService Binding="{BINDING_POST}"'
            ' Location="https://sp.example.org/acs-0" index="0" isDefault="false"/>'
            f'<md:AssertionConsumerService Binding="{BINDING_REDIRECT}"'
            ' Location="https://sp.example.org/acs-redirect" index="1" isDefault="true"/>'
            f'<md:AssertionConsumerService Binding="{BINDING_ARTIFACT}"'
            ' Location="https://sp.example.org/acs-artifact" index="2" isDefault="yes"/>'
            f'<md:AssertionConsumerService Binding="{BINDING_POST}"'
            ' Location="https://sp.example.org/acs-3" index="3"/>'
            f'<md:AssertionConsumerService Binding="{BINDING_POST}"'
            ' Location="https://sp.example.org/no-index"/>'
        )
        sp = (
            f'<md:EntityDescriptor entityID="{saml.SP}">'
            f"{sp_role(key_descriptor(peer.certificate), endpoints=endpoints)}"
            "</md:EntityDescriptor>"
        )
        work = self.publish([sp])
        facts = work.facts(saml.SP)
        self.assertEqual(
            facts["sp"]["assertion_consumer_services"],
            {
                "default_index": 3,
                "endpoints": [
                    {
                        "index": 0,
                        "binding": "post",
                        "location": "https://sp.example.org/acs-0",
                    },
                    {
                        "index": 3,
                        "binding": "post",
                        "location": "https://sp.example.org/acs-3",
                    },
                ],
            },
        )
        self.assertEqual(
            facts["sp"]["other_endpoints"],
            [
                {
                    "kind": "assertion_consumer_service",
                    "binding_uri": BINDING_REDIRECT,
                    "location": "https://sp.example.org/acs-redirect",
                },
                {
                    "kind": "assertion_consumer_service",
                    "binding_uri": BINDING_ARTIFACT,
                    "location": "https://sp.example.org/acs-artifact",
                },
            ],
        )

    def test_an_entity_with_the_two_roles(self):
        peer = key("feed-peer")
        both = (
            '<md:EntityDescriptor entityID="https://both.example.org/">'
            f"{idp_role(key_descriptor(peer.certificate))}"
            f"{sp_role(key_descriptor(peer.certificate))}"
            "</md:EntityDescriptor>"
        )
        work = self.publish([both])
        facts = work.facts("https://both.example.org/")
        self.assertIn("idp", facts)
        self.assertIn("sp", facts)

    def test_an_entity_with_no_extension(self):
        work = self.publish([entity(saml.IDP)])
        facts = work.facts(saml.IDP)
        self.assertEqual(
            facts,
            {
                "version": 2,
                "protocol": "saml",
                "entity_id": saml.IDP,
                "idp": {
                    "single_sign_on_services": [
                        {
                            "binding": "redirect",
                            "location": "https://idp.example.org/sso",
                        }
                    ],
                    "single_logout_services": [
                        {
                            "binding": "post",
                            "location": "https://idp.example.org/slo",
                            "response_location": "https://idp.example.org/slo-response",
                        }
                    ],
                },
            },
        )

    def test_the_entity_schema_has_the_definitions_of_the_descriptor(self):
        # A definition with the name of a definition of descriptor.schema.json is that
        # definition: the file has the names and the forms of the descriptor.
        with open(schema_path("descriptor.schema.json")) as file:
            descriptor = json.load(file)["definitions"]
        own = {"published_entity_id", "other_endpoint", "idp", "sp"}
        for name, definition in schema.ENTITY_SCHEMA["definitions"].items():
            if name in own:
                self.assertNotIn(name, descriptor)
                continue
            self.assertEqual(definition, descriptor[name], name)

    def test_a_manifest_with_no_json_file_is_replaced(self):
        work = self.publish([entity(saml.IDP)])
        for name in os.listdir(work.entities()):
            if name.endswith(".json"):
                os.remove(os.path.join(work.entities(), name))
        status, lines = work.run()
        self.assertEqual(status, EXIT_OK, lines)
        self.assertEqual(
            events(lines, "publish_end")[0]["channel.default"], "published"
        )
        self.assertEqual(events(lines, "channel_published")[0]["signatures"], 0)
        self.assertIsNotNone(work.facts(saml.IDP))
        self.assertEqual(work.entity_file_problems(), [])

    def test_the_json_file_of_a_place_is_used_again(self):
        work = Workspace()
        work.add_source(FEED)
        work.channels["copy"] = [{"url": FEED, "priority": 0, "omit": []}]
        work.add_body(FEED, signed(feed([entity(saml.IDP)])))
        status, lines = work.run()
        self.assertEqual(status, EXIT_OK, lines)
        name = hashlib.sha1(saml.IDP.encode()).hexdigest() + ".json"
        published = os.stat(os.path.join(work.entities(), name))
        self.assertEqual(published.st_nlink, 3)
        places = os.listdir(os.path.join(work.out, "store"))
        self.assertEqual(len(places), 1)
        stored = os.stat(os.path.join(work.out, "store", places[0], "entity-2.json"))
        self.assertEqual(stored.st_ino, published.st_ino)

    def test_a_signed_file_of_a_different_entity_is_skipped(self):
        other = "https://other.example.org/idp"
        work = self.publish([entity(saml.IDP), entity(other)])
        store = os.path.join(work.out, "store")
        signed_files = {}
        for place in os.listdir(store):
            for name in os.listdir(os.path.join(store, place)):
                if name.endswith(".xml"):
                    with open(os.path.join(store, place, name), "rb") as file:
                        signed_files[place] = (name, file.read())
        idp_place = next(
            place
            for place, item in signed_files.items()
            if saml.IDP.encode() in item[1]
        )
        other_place = next(place for place in signed_files if place != idp_place)
        # The signed file of the IdP gets the bytes of the other entity, and the place has
        # no JSON file: the next run makes it from the wrong document.
        name = signed_files[idp_place][0]
        with open(os.path.join(store, idp_place, name), "wb") as file:
            file.write(signed_files[other_place][1])
        os.remove(os.path.join(store, idp_place, "entity-2.json"))
        for item in os.listdir(work.entities()):
            if item.endswith(".json"):
                os.remove(os.path.join(work.entities(), item))
        status, lines = work.run()
        self.assertEqual(status, EXIT_OK, lines)
        skipped = events(lines, "descriptor_skipped")
        self.assertEqual([line["detail"] for line in skipped], ["entity_id"])
        self.assertIsNone(work.facts(saml.IDP))
        self.assertIsNotNone(work.facts(other))

    def test_an_entity_id_with_surrounding_white_space_is_trimmed(self):
        padded = f" {saml.IDP} "
        work = Workspace()
        work.add_source(FEED)
        work.add_body(FEED, signed(feed([entity(padded)])))
        status, lines = work.run()
        self.assertEqual(status, EXIT_OK, lines)
        self.assertEqual(events(lines, "descriptor_skipped"), [])
        self.assertIsNotNone(work.published(saml.IDP))
        self.assertIsNone(work.published(padded))


LOGO = "https://idp.example.org/logo.png"
OTHER_LOGO = "https://idp.example.org/other.png"
BASE = "https://mdq.example.org/channel/default/logos/"
OTHER_BASE = "https://mdq.example.org/channel/default/images/"
LOGO_TYPES = [
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
    "image/svg+xml",
    "image/x-icon",
    "image/vnd.microsoft.icon",
]


def data_url(media_type, data):
    return f"data:{media_type};base64,{base64.b64encode(data).decode()}"


def logo_path(text):
    return hashlib.sha256(text.encode()).hexdigest() + ".png"


def logo_idp(entity_id, logos, sp_logos=()):
    """An entity with an IdP role with the logo texts `logos`, and an SP role with
    `sp_logos` if it has some."""
    peer = key("feed-peer")
    keys = key_descriptor(peer.certificate)
    idp_ui = ui_info(
        "".join(
            f'<mdui:Logo width="80" height="60">{logo}</mdui:Logo>' for logo in logos
        )
    )
    roles = idp_role(keys, extensions=idp_ui)
    if sp_logos:
        sp_ui = ui_info(
            "".join(
                f'<mdui:Logo width="1" height="1">{logo}</mdui:Logo>'
                for logo in sp_logos
            )
        )
        roles += sp_role(keys, extensions=sp_ui)
    return f'<md:EntityDescriptor entityID="{entity_id}">{roles}</md:EntityDescriptor>'


class LogoTest(unittest.TestCase):
    """The logos of a release: SPECIFICATION.md, section 13.5.14."""

    def workspace(self, entities, base_url=BASE):
        work = Workspace()
        work.add_source(FEED)
        if base_url is not None:
            work.assets_base_urls["default"] = base_url
        work.add_body(FEED, signed(feed(entities)))
        lines = work.verify_all()
        self.assertFalse(events(lines, "body_refused"), lines)
        return work

    def verified_directory(self, work):
        (directory,) = [
            name for name in os.listdir(work.verified) if not name.endswith(".json")
        ]
        return os.path.join(work.verified, directory)

    def verified_lines(self, work):
        path = os.path.join(self.verified_directory(work), "entities.jsonl")
        with open(path) as file:
            return [json.loads(line) for line in file if line.strip()]

    def places(self, work):
        return sorted(os.listdir(os.path.join(work.out, "store")))

    def test_stage_a_gives_the_logo_urls_of_each_descriptor(self):
        long_url = "https://idp.example.org/" + "x" * 2048
        work = self.workspace(
            [
                logo_idp(
                    saml.IDP,
                    [
                        f"  {LOGO}\n",
                        "javascript:alert(1)",
                        "https://idp.example.org/a b.png",
                        long_url,
                        LOGO,
                        "http://idp.example.org/plain.gif",
                    ],
                    sp_logos=[OTHER_LOGO, LOGO],
                ),
                entity("https://none.example.org/"),
            ]
        )
        lines = {line[0]: line for line in self.verified_lines(work)}
        self.assertEqual(
            lines[saml.IDP][3],
            [LOGO, "http://idp.example.org/plain.gif", OTHER_LOGO],
        )
        self.assertEqual(lines["https://none.example.org/"][3], [])
        directory = self.verified_directory(work)
        with open(os.path.join(directory, "verified.json")) as file:
            self.assertEqual(json.load(file)["version"], 3)
        self.assertEqual(
            sorted(os.listdir(directory)),
            ["descriptors", "entities.jsonl", "verified.json"],
        )

    def test_stage_a_gives_the_text_of_each_data_url(self):
        # The data is not an image: saml-glovebox does not decode it.
        texts = [data_url(media_type, b"not an image") for media_type in LOGO_TYPES]
        encoded = base64.b64encode(b"white space").decode()
        spaced = f"data:image/png;base64,{encoded[:4]}\n  {encoded[4:8]}\t{encoded[8:]}"
        large = "data:image/png;base64," + "A" * (1536 * 1024)
        refused = [
            "data:image/png;base64,not base64!",
            "data:image/png;base64,",
            "data:image/png," + encoded,
            "data:image/bmp;base64," + encoded,
            "data:text/html;base64," + encoded,
            large,
        ]
        work = self.workspace([logo_idp(saml.IDP, texts + [spaced] + refused)])
        (line,) = self.verified_lines(work)
        self.assertEqual(line[3], texts + ["data:image/png;base64," + encoded])
        # A data URL of exactly 1.5 MiB has a path.
        largest = large[: 1536 * 1024]
        work = self.workspace([logo_idp(saml.IDP, [largest])])
        (line,) = self.verified_lines(work)
        self.assertEqual(line[3], [largest])

    def test_a_verified_directory_of_version_2_is_verified_again(self):
        work = self.workspace([logo_idp(saml.IDP, [LOGO])])
        path = os.path.join(self.verified_directory(work), "verified.json")
        with open(path) as file:
            verified = json.load(file)
        verified["version"] = 2
        with open(path, "w") as file:
            json.dump(verified, file)
        lines = work.verify_all()
        self.assertFalse(events(lines, "already_verified"), lines)
        self.assertTrue(events(lines, "body_verified"), lines)
        with open(path) as file:
            self.assertEqual(json.load(file)["version"], 3)

    def test_each_logo_with_a_path_gets_the_url_on_the_release(self):
        encoded = base64.b64encode(b"an image").decode()
        spaced = f"data:image/png;base64,{encoded[:4]}\n {encoded[4:]}"
        data_text = "data:image/png;base64," + encoded
        work = self.workspace(
            [logo_idp(saml.IDP, [f" {LOGO} ", spaced, "javascript:alert(1)"])]
        )
        status, lines = work.publish()
        self.assertEqual(status, EXIT_OK, lines)
        published = work.published(saml.IDP).decode()
        self.assertIn(f">{BASE}{logo_path(LOGO)}</mdui:Logo>", published)
        self.assertIn(f">{BASE}{logo_path(data_text)}</mdui:Logo>", published)
        self.assertIn(">javascript:alert(1)</mdui:Logo>", published)
        self.assertNotIn(LOGO, published)
        self.assertNotIn("data:image", published)
        self.assertIn('width="80" height="60"', published)
        self.assertEqual(
            [logo["url"] for logo in work.facts(saml.IDP)["idp"]["ui_info"]["logos"]],
            [BASE + logo_path(LOGO), BASE + logo_path(data_text)],
        )
        self.assertEqual(work.entity_file_problems(), [])
        self.assertIn("result", work.describe(saml.IDP))
        logos_key = hashlib.sha256(BASE.encode()).hexdigest()[:16]
        self.assertEqual(work.manifest_entities()[0][5], logos_key)
        (place,) = self.places(work)
        self.assertTrue(place.endswith("-" + logos_key), place)

    def test_logos_jsonl_and_the_logos_of_the_manifest(self):
        other = "https://other.example.org/idp"
        data_text = data_url("image/svg+xml", b"<svg/>")
        work = self.workspace(
            [
                logo_idp(saml.IDP, [LOGO, data_text]),
                logo_idp(other, [LOGO, OTHER_LOGO]),
                entity("https://none.example.org/"),
            ]
        )
        status, lines = work.publish()
        self.assertEqual(status, EXIT_OK, lines)
        expected = sorted(
            [logo_path(text), text] for text in (LOGO, OTHER_LOGO, data_text)
        )
        self.assertEqual(work.logos(), expected)
        self.assertEqual(work.manifest()["logos"], {"base_url": BASE, "count": 3})
        keys = {line[0]: line[5] for line in work.manifest_entities()}
        self.assertIsNone(keys["https://none.example.org/"])
        self.assertIsNotNone(keys[saml.IDP])
        self.assertEqual(keys[saml.IDP], keys[other])

    def test_a_channel_with_no_assets_base_url_does_not_change(self):
        other = "https://none.example.org/"
        work = self.workspace(
            [logo_idp(saml.IDP, [LOGO]), entity(other)], base_url=None
        )
        status, lines = work.publish()
        self.assertEqual(status, EXIT_OK, lines)
        self.assertIn(f">{LOGO}</mdui:Logo>", work.published(saml.IDP).decode())
        self.assertIsNone(work.manifest()["logos"])
        self.assertEqual(work.logos(), [])
        # The places and the digest of a run without logos: no logos key.
        entities = work.manifest_entities()
        self.assertEqual([line[5] for line in entities], [None, None])
        text = "".join(f"{line[0]}\t{line[2]}\n" for line in sorted(entities))
        digest = hashlib.sha256(text.encode()).hexdigest()
        self.assertEqual(work.manifest()["digest"], digest)
        for place in self.places(work):
            self.assertRegex(place, "^[0-9a-f]{64}-[0-9a-f]{16}$")

    def test_a_second_run_with_the_same_base_url_is_current(self):
        work = self.workspace([logo_idp(saml.IDP, [LOGO])])
        status, lines = work.publish()
        self.assertEqual(status, EXIT_OK, lines)
        manifest = work.manifest()["manifest_id"]
        status, lines = work.publish()
        self.assertEqual(status, EXIT_OK, lines)
        self.assertEqual(events(lines, "publish_end")[0]["channel.default"], "current")
        self.assertEqual(work.manifest()["manifest_id"], manifest)

    def test_a_new_base_url_signs_only_the_descriptors_with_logos(self):
        other = "https://none.example.org/"
        work = self.workspace([logo_idp(saml.IDP, [LOGO]), entity(other)])
        status, lines = work.publish()
        self.assertEqual(status, EXIT_OK, lines)
        self.assertEqual(events(lines, "channel_published")[0]["signatures"], 2)
        work.assets_base_urls["default"] = OTHER_BASE
        status, lines = work.publish()
        self.assertEqual(status, EXIT_OK, lines)
        self.assertEqual(events(lines, "channel_published")[0]["signatures"], 1)
        self.assertIn(
            f">{OTHER_BASE}{logo_path(LOGO)}</mdui:Logo>",
            work.published(saml.IDP).decode(),
        )
        self.assertEqual(work.manifest()["logos"], {"base_url": OTHER_BASE, "count": 1})
        # A base URL for a channel whose descriptors have no logo changes only the manifest.
        plain = self.workspace([entity(other)], base_url=None)
        self.assertEqual(plain.publish()[0], EXIT_OK)
        plain.assets_base_urls["default"] = BASE
        status, lines = plain.publish()
        self.assertEqual(status, EXIT_OK, lines)
        self.assertEqual(events(lines, "channel_published")[0]["signatures"], 0)
        self.assertEqual(plain.manifest()["logos"], {"base_url": BASE, "count": 0})
        status, lines = plain.publish()
        self.assertEqual(events(lines, "publish_end")[0]["channel.default"], "current")


if __name__ == "__main__":
    unittest.main()
