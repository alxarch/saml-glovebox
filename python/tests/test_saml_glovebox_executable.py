"""The SDK with the real executable: a login, a logout, a publication and the commands.

The tests run only if SAML_GLOVEBOX names the executable. They use only the SDK and openssl:
`CommandLine` makes the metadata of the two local entities, and the files come from
`saml_glovebox.files`.
"""

import asyncio
import hashlib
import json
import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

import pytest

from saml_glovebox import (
    AssertionInput,
    Attribute,
    AuthnStatementInput,
    CertificateFile,
    CommandFailed,
    CommandLine,
    ConditionFailed,
    ConfiguredFeedSource,
    DescriptorAssertionConsumerService,
    DescriptorAssertionConsumerServices,
    DescriptorEncryptionKey,
    DescriptorSigningKey,
    DescriptorSingleLogoutService,
    DescriptorSingleSignOnService,
    FeedClient,
    FeedModeSettings,
    FeedSettings,
    IdpClient,
    IdpDescriptor,
    MetadataSettings,
    MetadataUnusable,
    NameId,
    PostMessage,
    ProcessTransport,
    PublishClient,
    RedirectMessage,
    ReplayProtectedClient,
    ReplayRefused,
    SolicitedRequirement,
    SpClient,
    SpDescriptor,
    SpModeSettings,
    SubjectConfirmationInput,
    SubjectInput,
    json_text,
    read_descriptor,
    read_entity,
    read_settings,
)
from saml_glovebox.publication import Source, verify_key_for

SAML_GLOVEBOX = os.environ.get("SAML_GLOVEBOX", "")
pytestmark = pytest.mark.skipif(
    not (
        os.path.isfile(SAML_GLOVEBOX)
        and os.access(SAML_GLOVEBOX, os.X_OK)
        and shutil.which("openssl")
    ),
    reason="SAML_GLOVEBOX does not name an executable file, or openssl is missing",
)

SP = "https://sp.example.org/sp"
IDP = "https://idp.example.org/idp"
ACS = "https://sp.example.org/acs"
SSO = "https://idp.example.org/sso"
PASSWORD = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
PERSISTENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
MD = "urn:oasis:names:tc:SAML:2.0:metadata"
FEED = "https://feed.example.org/feed.xml"


def utc(offset_seconds=0):
    moment = time.gmtime(time.time() + offset_seconds)
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", moment)


def openssl(*arguments):
    return subprocess.run(
        ["openssl", *arguments], check=True, capture_output=True
    ).stdout


@dataclass
class Entity:
    """The files of one local entity, and the options of its process."""

    key: Path
    certificate: Path
    descriptor: Path
    metadata_dir: Path
    options: list[str]
    metadata: str = ""


def make_key(folder, name):
    """Makes an active key directory with one key, and the certificate of the key."""
    key, certificate = folder / f"{name}.key", folder / f"{name}.crt"
    openssl(
        *["req", "-x509", "-nodes", "-days", "30", "-subj", f"/CN={name}"],
        *["-newkey", "rsa:2048", "-keyout", str(key), "-out", str(certificate)],
    )
    key.chmod(0o600)
    public = openssl("pkey", "-in", str(key), "-pubout", "-outform", "DER")
    keys = folder / f"{name}-keys"
    keys.mkdir(mode=0o700)
    active = keys / f"spki-sha256-{hashlib.sha256(public).hexdigest()}.pem"
    shutil.copy(key, active)
    return key, certificate, keys


def make_entity(folder, name, make_descriptor):
    key, certificate, keys = make_key(folder, name)
    path = CertificateFile(source="file", path=str(certificate))
    descriptor = folder / f"{name}.json"
    descriptor.write_text(
        json_text(
            make_descriptor(
                [
                    DescriptorSigningKey(use="signing", certificate=path),
                    DescriptorEncryptionKey(use="encryption", certificate=path),
                ]
            )
        )
    )
    metadata_dir = folder / f"{name}-metadata"
    metadata_dir.mkdir()
    options = ["--descriptor", str(descriptor), "--active-keys", str(keys)]
    options += ["--metadata-dir", str(metadata_dir), "--metadata-trust", "source"]
    entity = Entity(key, certificate, descriptor, metadata_dir, options)
    entity.metadata = CommandLine([SAML_GLOVEBOX]).sign_metadata(
        name,
        descriptor=str(descriptor),
        signing_key=str(key),
        valid_until=utc(86400),
    )
    return entity


def sp_descriptor(keys):
    return SpDescriptor(
        conforms_to=["web_sso"],
        entity_id=SP,
        authn_requests_signed=True,
        want_assertions_signed=True,
        keys=keys,
        assertion_consumer_services=DescriptorAssertionConsumerServices(
            default_index=0,
            endpoints=[
                DescriptorAssertionConsumerService(
                    index=0, binding="post", location=ACS
                )
            ],
        ),
        single_logout_services=[
            DescriptorSingleLogoutService(
                binding="redirect", location="https://sp.example.org/slo"
            )
        ],
    )


def idp_descriptor(keys):
    return IdpDescriptor(
        conforms_to=["web_sso"],
        entity_id=IDP,
        want_authn_requests_signed=True,
        keys=keys,
        single_sign_on_services=[
            DescriptorSingleSignOnService(binding="redirect", location=SSO)
        ],
        single_logout_services=[
            DescriptorSingleLogoutService(
                binding="redirect", location="https://idp.example.org/slo"
            )
        ],
    )


@pytest.fixture(scope="module")
def entities(tmp_path_factory):
    folder = tmp_path_factory.mktemp("entities")
    return (
        make_entity(folder, "sp", sp_descriptor),
        make_entity(folder, "idp", idp_descriptor),
    )


def give_metadata(client, entity_id, metadata):
    """Writes the metadata of a peer to the path that the process gives."""
    with pytest.raises(MetadataUnusable) as missing:
        client.describe_metadata(entity=entity_id)
    assert missing.value.cause == "missing"
    Path(missing.value.path).write_text(metadata)


@pytest.fixture
def clients(entities, tmp_path):
    """The client of each entity. Each has the metadata of the other."""
    made = []
    for name, role, entity in zip(["sp", "idp"], [SpClient, IdpClient], entities):
        for old in entity.metadata_dir.iterdir():
            old.unlink()
        transport = ProcessTransport(
            [SAML_GLOVEBOX, name, "jsonrpc", *entity.options],
            slots_dir=str(tmp_path / f"{name}-slots"),
        )
        made.append(role(transport, 20.0))
    sp, idp = made
    give_metadata(sp, IDP, entities[1].metadata)
    give_metadata(idp, SP, entities[0].metadata)
    return sp, idp


class MemoryGuard:
    """A `ReplayGuard` in the memory of the test."""

    def __init__(self):
        self.keys = set()

    def lock(self, contract, entries, deadline):
        keys = {entry.replay_key for entry in entries}
        if keys & self.keys:
            raise ReplayRefused("used")
        self.keys |= keys


def login(sp, idp):
    """A login to the point where the browser has the response: the message and `require`."""
    request = sp.create_authn_request(idp=IDP, binding="redirect", relay_state="r")
    decoded = idp.decode_authn_request(
        message=RedirectMessage(binding="redirect", query=request.query)
    )
    assert decoded.unsigned_request is None
    assert decoded.signed_request.issuer == SP
    assert decoded.signed_request.id == request.id
    assert decoded.response_endpoint.location == ACS
    response = idp.create_response(
        sp=SP,
        in_response_to=request.id,
        destination=ACS,
        assertions=[
            AssertionInput(
                subject=SubjectInput(
                    name_id=NameId(value="user-1", format=PERSISTENT),
                    confirmation=SubjectConfirmationInput(recipient=ACS),
                ),
                authn_statements=[
                    AuthnStatementInput(
                        authn_instant=utc(),
                        session_index="s1",
                        context={"class_ref": PASSWORD},
                    )
                ],
                attributes=[Attribute(name="urn:oid:0.1", values=["a", "b"])],
            )
        ],
    )
    require = SolicitedRequirement(
        mode="solicited", request_id=request.id, issuer=IDP, recipient=ACS
    )
    return PostMessage(binding="post", encoded=response.encoded), require


def test_a_login_is_accepted_one_time(clients):
    sp, idp = clients
    message, require = login(sp, idp)
    protected = ReplayProtectedClient(sp, MemoryGuard())
    verified = protected.verify_login_response(message=message, require=require)
    (assertion,) = verified.assertions
    assert assertion.issuer == IDP
    assert assertion.subject.name_id.value == "user-1"
    assert assertion.attributes[0].values == ["a", "b"]
    assert len(verified.replay) == 1
    with pytest.raises(ReplayRefused):
        protected.verify_login_response(message=message, require=require)


def test_a_response_to_a_different_request_is_refused(clients):
    sp, idp = clients
    message, require = login(sp, idp)
    other = require.model_copy(update={"request_id": "_" + "0" * 32})
    with pytest.raises(ConditionFailed) as error:
        sp.verify_response(message=message, require=other)
    assert error.value.check == "in_response_to"


def test_the_threads_of_an_event_loop_can_share_a_client(clients):
    sp, idp = clients

    async def describe():
        return await asyncio.gather(
            *(asyncio.to_thread(sp.describe_metadata, entity=IDP) for _ in range(3))
        )

    assert [item.entity_id for item in asyncio.run(describe())] == [IDP] * 3


def test_a_logout(clients):
    sp, idp = clients
    name_id = NameId(value="user-1", format=PERSISTENT)
    request = sp.create_logout_request(
        peer=IDP, name_id=name_id, session_indexes=["s1"], binding="redirect"
    )
    verified = idp.verify_logout_request(
        message=RedirectMessage(binding="redirect", query=request.query)
    )
    assert (verified.issuer, verified.name_id.value) == (SP, "user-1")
    assert verified.session_indexes == ["s1"]
    answer = idp.create_logout_response(
        peer=SP, in_response_to=request.id, binding="redirect"
    )
    result = sp.verify_logout_response(
        message=RedirectMessage(binding="redirect", query=answer.query),
        request_id=request.id,
        issuer=IDP,
    )
    assert result.in_response_to == request.id


@pytest.mark.parametrize(
    "url", [FEED, "https://feed.example.org/m\u00e9tadonn\u00e9es.xml"]
)
def test_a_feed_is_verified_and_its_descriptor_signed(entities, tmp_path, url):
    folders = {name: tmp_path / name for name in ["input", "store"]}
    for folder in folders.values():
        folder.mkdir(mode=0o700)
    idp_metadata = entities[1].metadata.partition("?>")[2]
    assert "EntityDescriptor" in idp_metadata
    (folders["input"] / "feed.xml").write_text(
        f'<md:EntitiesDescriptor xmlns:md="{MD}" validUntil="{utc(86400)}">'
        f"{idp_metadata}</md:EntitiesDescriptor>"
    )
    source = ConfiguredFeedSource(mode="configured", require_valid_until=True)
    settings = tmp_path / "feed.json"
    settings.write_text(
        json_text(FeedModeSettings(feed=FeedSettings(sources={url: source})))
    )
    feed_options = ["--settings", str(settings)]
    feed_options += ["--feed-input-dir", str(folders["input"])]
    feed_options += ["--store-dir", str(folders["store"])]
    CommandLine([SAML_GLOVEBOX]).check("feed", feed_options)
    feed = FeedClient(
        ProcessTransport(
            [SAML_GLOVEBOX, "feed", "jsonrpc", *feed_options],
            slots_dir=str(tmp_path / "feed-slots"),
        ),
        20.0,
    )
    assert feed.get_process_info().sources[0].mode == "configured"
    verified = feed.verify_feed(url=url, input="feed.xml")
    assert (verified.descriptor_count, verified.skipped_count) == (1, 0)
    # The host and the executable make the same key.
    host_source = Source(url, "configured", [], True, 86400, 86400)
    assert verified.verify_key == verify_key_for(host_source)

    publish_options = ["--publisher-key", str(entities[0].key)]
    publish_options += ["--publisher-certificate", str(entities[0].certificate)]
    publish_options += ["--store-dir", str(folders["store"])]
    publish_options += ["--publish-max-validity-seconds", "86400"]
    CommandLine([SAML_GLOVEBOX]).self_test("publish", publish_options)
    publish = PublishClient(
        ProcessTransport(
            [SAML_GLOVEBOX, "publish", "jsonrpc", *publish_options],
            slots_dir=str(tmp_path / "publish-slots"),
        ),
        20.0,
    )
    bundle = folders["store"] / verified.out
    (line,) = (bundle / "descriptors.jsonl").read_text().splitlines()
    descriptor_sha256 = json.loads(line)["sha256"]
    facts = bundle / "descriptors" / f"{descriptor_sha256}.json"
    entity = read_entity(facts.read_bytes())
    assert entity.entity_id == IDP and entity.sp is None
    assert entity.idp.single_sign_on_services[0].location == SSO
    assert json.loads(json_text(entity)) == json.loads(facts.read_bytes())

    signed = publish.sign_descriptor(
        body_sha256=verified.body_sha256,
        verify_key=verified.verify_key,
        descriptor_sha256=descriptor_sha256,
        now=utc(),
    )
    assert signed.descriptor_sha256 == descriptor_sha256
    assert (folders["store"] / signed.out).exists()


def test_check_and_self_test(entities, tmp_path):
    line = CommandLine([SAML_GLOVEBOX])
    sp = entities[0]
    line.check("sp", sp.options)
    line.self_test("sp", sp.options)
    settings = tmp_path / "settings.json"
    document = SpModeSettings(metadata=MetadataSettings(max_age_seconds=60))
    settings.write_text(json_text(document))
    line.check("sp", [*sp.options, "--settings", str(settings)])
    with pytest.raises(CommandFailed) as error:
        line.check("idp", [*sp.options, "--settings", str(settings)])
    assert error.value.status > 0 and error.value.text


def test_version_schema_and_sql():
    line = CommandLine([SAML_GLOVEBOX])
    versions = line.get_versions()
    assert {"saml-glovebox", "xmlsec", "libxml2", "openssl"} <= set(versions)
    assert line.get_schema("openrpc")["openrpc"]
    for name in ["settings", "descriptor", "entity"]:
        assert line.get_schema(name)["$schema"]
    (migration,) = line.get_sql_migrations()
    assert migration.version == line.get_sql_schema_version() == 1
    assert hashlib.sha256(migration.sql.encode()).hexdigest() == migration.sha256


def test_the_files_of_the_fixtures_are_read(entities):
    assert read_descriptor(entities[0].descriptor.read_bytes()).entity_id == SP
    assert read_settings('{"mode": "sp"}') == SpModeSettings()
