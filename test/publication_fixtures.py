"""Feed and metadata fixtures for the publication method tests."""

import time

import saml
from harness import idp_role, key, key_descriptor, sp_role

MD = "urn:oasis:names:tc:SAML:2.0:metadata"
BINDING_ARTIFACT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact"
DS = "http://www.w3.org/2000/09/xmldsig#"
MDRPI = "urn:oasis:names:tc:SAML:metadata:rpi"
ENTITIES = "urn:oasis:names:tc:SAML:2.0:metadata:EntitiesDescriptor"
MDUI = "urn:oasis:names:tc:SAML:metadata:ui"
FEED = "https://feed.example.org/feed.xml"
OTHER = "https://other.example.org/feed.xml"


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


def ui_info(content):
    return f'<mdui:UIInfo xmlns:mdui="{MDUI}">{content}</mdui:UIInfo>'


def logo_idp(entity_id, logos, sp_logos=()):
    """An entity with an IdP role with the logo texts `logos`."""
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
