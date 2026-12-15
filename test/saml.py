"""Makes SAML messages and metadata files for the tests.

The signatures are made with the xmlsec1 command of the test image, which is a different build
than the libraries of saml-glovebox. Thus the two must agree.
"""

import base64
import hashlib
import os
import re
import subprocess
import tempfile
from xml.dom import minidom

from harness import DIRECTORY, entity_descriptor, idp_role, key_descriptor, metadata_dir

IDP = "https://idp.example.org/idp"
NAMESPACES = (
    'xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"'
    ' xmlns:ds="http://www.w3.org/2000/09/xmldsig#"'
)
EXCLUSIVE = "http://www.w3.org/2001/10/xml-exc-c14n#"
INCLUSIVE = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
NS_XS = "http://www.w3.org/2001/XMLSchema"
RSA_SHA1 = "http://www.w3.org/2000/09/xmldsig#rsa-sha1"
RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
RSA_PSS_SHA256 = "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1"
SHA1 = "http://www.w3.org/2000/09/xmldsig#sha1"
SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"
MGF1_SHA256 = "http://www.w3.org/2009/xmlenc11#mgf1sha256"
PSS_MGF1 = "http://www.w3.org/2007/05/xmldsig-more#MGF1"

_counter = 0


_xmlsec_options = None


def xmlsec1(action: str, *arguments: str) -> list[str]:
    """The xmlsec1 command for `action`, with the options of this version of xmlsec1.

    xmlsec1 1.3 finds a private key only through the ds:KeyInfo of the message unless
    --lax-key-search is given. xmlsec1 1.2.41 (Debian 13) searches by key type and has
    no such option. The options are read when xmlsec1 first runs, so a test that does
    not sign with xmlsec1 does not need the command.
    """
    global _xmlsec_options
    if _xmlsec_options is None:
        result = subprocess.run(
            ["xmlsec1", "--help-sign"], capture_output=True, text=True, check=False
        )
        if "--lax-key-search" in result.stdout + result.stderr:
            _xmlsec_options = ["--lax-key-search"]
        else:
            _xmlsec_options = []
    return ["xmlsec1", action, *_xmlsec_options, *arguments]


def transform(algorithm, content=""):
    return f'<ds:Transform Algorithm="{algorithm}">{content}</ds:Transform>'


def signature_template(
    reference_id,
    canonicalization=EXCLUSIVE,
    method=RSA_SHA256,
    digest=SHA256,
    transforms=None,
    uri=None,
    more_references="",
    more="",
):
    """A ds:Signature with no values. The xmlsec1 command puts the values in it."""
    if transforms is None:
        transforms = transform(ENVELOPED) + transform(EXCLUSIVE)
    if uri is None:
        uri = "#" + reference_id
    return (
        "<ds:Signature><ds:SignedInfo>"
        f'<ds:CanonicalizationMethod Algorithm="{canonicalization}"/>'
        f'<ds:SignatureMethod Algorithm="{method}"/>'
        f'<ds:Reference URI="{uri}"><ds:Transforms>{transforms}</ds:Transforms>'
        f'<ds:DigestMethod Algorithm="{digest}"/><ds:DigestValue/></ds:Reference>{more_references}'
        "</ds:SignedInfo><ds:SignatureValue/><ds:KeyInfo><ds:X509Data/></ds:KeyInfo>"
        f"{more}</ds:Signature>"
    )


def fake_signature(reference_id, **options):
    """A signature with values that are not correct, for a message that must not verify."""
    template = signature_template(reference_id, **options)
    return template.replace(
        "<ds:DigestValue/>", "<ds:DigestValue>AAAA</ds:DigestValue>"
    ).replace("<ds:SignatureValue/>", "<ds:SignatureValue>AAAA</ds:SignatureValue>")


def assertion(
    assertion_id="_a1", content="", signature="", issuer=IDP, text="user@example.org"
):
    """A saml:Assertion. `signature` is the XML of its ds:Signature, or ""."""
    return (
        f'<saml:Assertion ID="{assertion_id}" Version="2.0" IssueInstant="2026-01-01T00:00:00Z">'
        f"<saml:Issuer>{issuer}</saml:Issuer>{signature}{content}"
        '<saml:AttributeStatement><saml:Attribute Name="mail">'
        f"<saml:AttributeValue>{text}</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>"
        "</saml:Assertion>"
    )


def response(
    content="",
    response_id="_r1",
    signature="",
    issuer=IDP,
    attributes="",
    name="Response",
):
    """A samlp:Response as text. `issuer` None gives a response with no issuer."""
    issuer_element = (
        f"<saml:Issuer>{issuer}</saml:Issuer>" if issuer is not None else ""
    )
    return (
        f'<samlp:{name} {NAMESPACES} ID="{response_id}" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"'
        f"{attributes}>{issuer_element}{signature}"
        '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>'
        f"{content}</samlp:{name}>"
    )


def sign(document, key, node_id, certificate=False):
    """Signs the element with the ID `node_id`, which has a signature template. Returns text.

    With certificate=True the certificate of the key is put in ds:KeyInfo.
    """
    global _counter
    _counter += 1
    source = os.path.join(DIRECTORY, f"sign-{_counter}.xml")
    target = os.path.join(DIRECTORY, f"signed-{_counter}.xml")
    with open(source, "w") as file:
        file.write(document)
    key_option = key.path
    if certificate:
        key_option += "," + key.path.replace(".key", ".crt")
    command = xmlsec1("--sign")
    if "<ds:KeyValue" in document:
        command += ["--enabled-key-data", "key-value"]
    command += ["--privkey-pem", key_option]
    for name in [
        "urn:oasis:names:tc:SAML:2.0:protocol:Response",
        "urn:oasis:names:tc:SAML:2.0:protocol:AuthnRequest",
        "urn:oasis:names:tc:SAML:2.0:protocol:LogoutRequest",
        "urn:oasis:names:tc:SAML:2.0:protocol:LogoutResponse",
        "urn:oasis:names:tc:SAML:2.0:assertion:Assertion",
        "urn:oasis:names:tc:SAML:2.0:metadata:EntityDescriptor",
        "Signed",
    ]:
        command += ["--id-attr:ID", name]
    command += ["--node-id", node_id, "--output", target, source]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise RuntimeError(
            f"xmlsec1 --sign failed for {node_id}: {result.stderr[-2000:]}"
        )
    with open(target) as file:
        signed = file.read()
    os.remove(source)
    os.remove(target)
    return signed


def sign_node(document, key, node_name, certificate=False):
    """Signs the element selected by --node-name, which has a signature template.

    Use this for a whole-document signature: node_name is the qualified name after a
    namespace URI, for example urn:oasis:names:tc:SAML:2.0:metadata:EntityDescriptor.
    """
    global _counter
    _counter += 1
    source = os.path.join(DIRECTORY, f"sign-{_counter}.xml")
    target = os.path.join(DIRECTORY, f"signed-{_counter}.xml")
    with open(source, "w") as file:
        file.write(document)
    key_option = key.path
    if certificate:
        key_option += "," + key.path.replace(".key", ".crt")
    command = xmlsec1("--sign")
    if "<ds:KeyValue" in document:
        command += ["--enabled-key-data", "key-value"]
    command += [
        "--privkey-pem",
        key_option,
        "--node-name",
        node_name,
        "--output",
        target,
        source,
    ]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise RuntimeError(
            f"xmlsec1 --sign --node-name failed for {node_name}: {result.stderr[-2000:]}"
        )
    with open(target) as file:
        signed = file.read()
    os.remove(source)
    os.remove(target)
    return signed


def _escape_text(text):
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\r", "&#xD;")
    )


def _escape_attribute(text):
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace('"', "&quot;")
        .replace("\t", "&#x9;")
        .replace("\n", "&#xA;")
        .replace("\r", "&#xD;")
    )


def _canonicalize(node, scope, rendered):
    """The exclusive canonical form of an element, without comments (C14N 1.0)."""
    if node.nodeType == node.TEXT_NODE or node.nodeType == node.CDATA_SECTION_NODE:
        return _escape_text(node.data)
    if node.nodeType != node.ELEMENT_NODE:
        # A comment or a processing instruction is not in exclusive canonicalization.
        return ""

    scope = dict(scope)
    for attribute in node.attributes.values():
        if attribute.name == "xmlns":
            scope[""] = attribute.value
        elif attribute.name.startswith("xmlns:"):
            scope[attribute.name[6:]] = attribute.value

    # The namespaces that this element or its attributes visibly use.
    utilized = {}
    element_prefix = node.prefix or ""
    if node.namespaceURI:
        utilized[element_prefix] = node.namespaceURI
    for attribute in node.attributes.values():
        if attribute.name == "xmlns" or attribute.name.startswith("xmlns:"):
            continue
        if attribute.namespaceURI:
            utilized[attribute.prefix or ""] = attribute.namespaceURI

    rendered = dict(rendered)
    declarations = []
    for prefix in sorted(utilized):
        if prefix == "xml":
            continue
        uri = utilized[prefix]
        if rendered.get(prefix) != uri:
            name = "xmlns" if prefix == "" else "xmlns:" + prefix
            declarations.append(f' {name}="{_escape_attribute(uri)}"')
            rendered[prefix] = uri

    attributes = [
        attribute
        for attribute in node.attributes.values()
        if not (attribute.name == "xmlns" or attribute.name.startswith("xmlns:"))
    ]
    attributes.sort(key=lambda a: (a.namespaceURI or "", a.localName or a.name))
    written = []
    for attribute in attributes:
        name = attribute.name
        written.append(f' {name}="{_escape_attribute(attribute.value)}"')

    name = node.tagName
    content = "".join(
        _canonicalize(child, scope, rendered) for child in node.childNodes
    )
    return f"<{name}{''.join(declarations)}{''.join(written)}>{content}</{name}>"


def signed_info_canonical(document):
    """The bytes of ds:SignedInfo in its exclusive canonical form."""
    parsed = minidom.parseString(document.encode())
    elements = parsed.getElementsByTagNameNS(
        "http://www.w3.org/2000/09/xmldsig#", "SignedInfo"
    )
    if not elements:
        raise ValueError("the document has no ds:SignedInfo")
    scope = {}
    ancestor = elements[0].parentNode
    chain = []
    while ancestor is not None and ancestor.nodeType == ancestor.ELEMENT_NODE:
        chain.append(ancestor)
        ancestor = ancestor.parentNode
    for element in reversed(chain):
        for attribute in element.attributes.values():
            if attribute.name == "xmlns":
                scope[""] = attribute.value
            elif attribute.name.startswith("xmlns:"):
                scope[attribute.name[6:]] = attribute.value
    return _canonicalize(elements[0], scope, {}).encode()


def pss_params(salt_length=32, digest=SHA256, mgf=PSS_MGF1, trailer=1):
    """pss:RSAPSSParams with explicit values for the RSA-PSS signature method."""
    return (
        '<dsig11:RSAPSSParams xmlns:dsig11="http://www.w3.org/2007/05/xmldsig-more#">'
        f'<ds:DigestMethod Algorithm="{digest}"/>'
        f'<dsig11:MaskGenerationFunction Algorithm="{mgf}">'
        f'<ds:DigestMethod Algorithm="{digest}"/>'
        "</dsig11:MaskGenerationFunction>"
        f"<dsig11:SaltLength>{salt_length}</dsig11:SaltLength>"
        f"<dsig11:TrailerField>{trailer}</dsig11:TrailerField>"
        "</dsig11:RSAPSSParams>"
    )


def sign_pss(document, key, params=""):
    """Signs the existing ds:SignedInfo with RSA-PSS SHA-256 and OPENSSL.

    The document has a ds:Signature with a SignatureMethod and a SignedInfo from a
    signature that xmlsec1 made. Its DigestValue is unchanged: only the method and the
    signature value are for the new signature. `params` is the content of the
    ds:SignatureMethod, for example pss_params().
    """
    document = re.sub(
        r'(<ds:SignatureMethod[^>]*Algorithm=")[^"]*(")',
        r"\1" + RSA_PSS_SHA256 + r"\2",
        document,
        count=1,
    )
    if params:
        document = re.sub(
            r"(<ds:SignatureMethod[^>]*?)/>",
            r"\1>" + params + "</ds:SignatureMethod>",
            document,
            count=1,
        )
    canonical = signed_info_canonical(document)
    with tempfile.TemporaryDirectory(prefix="saml-glovebox-pss-") as directory:
        signed_info = os.path.join(directory, "signed-info")
        with open(signed_info, "wb") as file:
            file.write(canonical)
        result = subprocess.run(
            [
                "openssl",
                "dgst",
                "-sha256",
                "-sign",
                key.path,
                "-sigopt",
                "rsa_padding_mode:pss",
                "-sigopt",
                "rsa_pss_saltlen:digest",
                "-out",
                os.path.join(directory, "signature"),
                signed_info,
            ],
            capture_output=True,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"openssl cannot sign with RSA-PSS: {result.stderr[-2000:]}"
            )
        with open(os.path.join(directory, "signature"), "rb") as file:
            signature = base64.b64encode(file.read()).decode()
    return re.sub(
        r"(<ds:SignatureValue>).*?(</ds:SignatureValue>)",
        lambda match: match.group(1) + signature + match.group(2),
        document,
        count=1,
        flags=re.S,
    )


def verify_pss(document, key):
    """True if the ds:SignatureValue is an RSA-PSS SHA-256 signature of ds:SignedInfo."""
    matches = re.findall(
        r"<ds:SignatureValue>(.*?)</ds:SignatureValue>", document, flags=re.S
    )
    if not matches:
        return False
    signature = base64.b64decode(matches[0])
    canonical = signed_info_canonical(document)
    with tempfile.TemporaryDirectory(prefix="saml-glovebox-pss-") as directory:
        signature_path = os.path.join(directory, "signature")
        signed_info = os.path.join(directory, "signed-info")
        public_key = os.path.join(directory, "public-key.pem")
        with open(signature_path, "wb") as file:
            file.write(signature)
        with open(signed_info, "wb") as file:
            file.write(canonical)
        result = subprocess.run(
            ["openssl", "pkey", "-in", key.path, "-pubout", "-out", public_key],
            capture_output=True,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(f"openssl cannot read the key: {result.stderr[-2000:]}")
        result = subprocess.run(
            [
                "openssl",
                "dgst",
                "-sha256",
                "-verify",
                public_key,
                "-signature",
                signature_path,
                "-sigopt",
                "rsa_padding_mode:pss",
                "-sigopt",
                "rsa_pss_saltlen:digest",
                signed_info,
            ],
            capture_output=True,
            check=False,
        )
    return result.returncode == 0


def encode(document):
    """The value of the form field SAMLResponse for a message."""
    if isinstance(document, str):
        document = document.encode()
    return base64.b64encode(document).decode()


def metadata_file_path(entity_id=IDP):
    """The path of the metadata file of an entity in the metadata directory of the tests."""
    name = hashlib.sha1(entity_id.encode()).hexdigest() + ".xml"
    return os.path.join(os.path.realpath(metadata_dir()), name)


def write_metadata(keys, entity_id=IDP, attributes="", role=None, content=None):
    """Writes the metadata file of an identity provider with the certificates of `keys`.

    The file gets a temporary name and is then renamed, as a caller must do.
    """
    if content is None:
        if role is None:
            role = idp_role(
                "".join(key_descriptor(key.certificate, "signing") for key in keys)
            )
        content = entity_descriptor(role, entity_id)
        if attributes:
            content = content.replace(
                b" entityID=", attributes.encode() + b" entityID=", 1
            )
    path = metadata_file_path(entity_id)
    with open(path + ".tmp", "wb") as file:
        file.write(content)
    os.replace(path + ".tmp", path)
    return path


def clear_metadata():
    """Deletes each file of the metadata directory of the tests."""
    directory = metadata_dir()
    for name in os.listdir(directory):
        os.remove(os.path.join(directory, name))


AES128_CBC = "http://www.w3.org/2001/04/xmlenc#aes128-cbc"
AES256_CBC = "http://www.w3.org/2001/04/xmlenc#aes256-cbc"
AES128_GCM = "http://www.w3.org/2009/xmlenc11#aes128-gcm"
AES256_GCM = "http://www.w3.org/2009/xmlenc11#aes256-gcm"
TRIPLE_DES = "http://www.w3.org/2001/04/xmlenc#tripledes-cbc"
RSA_OAEP = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"
RSA_1_5 = "http://www.w3.org/2001/04/xmlenc#rsa-1_5"
RSA_OAEP_SHA256 = "http://www.w3.org/2009/xmlenc11#rsa-oaep"
ECDH_ES = "http://www.w3.org/2009/xmlenc11#ECDH-ES"
CONCAT_KDF = "http://www.w3.org/2009/xmlenc11#ConcatKDF"
KW_AES128 = "http://www.w3.org/2001/04/xmlenc#kw-aes128"
KW_AES256 = "http://www.w3.org/2001/04/xmlenc#kw-aes256"
SESSION_KEYS = {
    AES128_CBC: "aes-128",
    AES256_CBC: "aes-256",
    AES128_GCM: "aes-128",
    AES256_GCM: "aes-256",
    TRIPLE_DES: "des-192",
}
XENC = 'xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"'


def encrypted(element, name="EncryptedAssertion"):
    """The element in the SAML element that carries it after encryption."""
    return f"<saml:{name}>{element}</saml:{name}>"


def encrypt(document, key, node_id, data=AES128_CBC, transport=RSA_OAEP):
    """Encrypts the element with the ID `node_id` for the certificate of `key`. Returns text.

    The element is replaced by an xenc:EncryptedData with one xenc:EncryptedKey in its
    ds:KeyInfo, as pysaml2 makes it.
    """
    global _counter
    _counter += 1
    template = (
        f'<xenc:EncryptedData {XENC} xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="ED{_counter}"'
        ' Type="http://www.w3.org/2001/04/xmlenc#Element">'
        f'<xenc:EncryptionMethod Algorithm="{data}"/><ds:KeyInfo><xenc:EncryptedKey Id="EK{_counter}">'
        f'<xenc:EncryptionMethod Algorithm="{transport}"/>'
        "<xenc:CipherData><xenc:CipherValue/></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo>"
        "<xenc:CipherData><xenc:CipherValue/></xenc:CipherData></xenc:EncryptedData>"
    )
    paths = [
        os.path.join(DIRECTORY, f"encrypt-{_counter}-{part}.xml")
        for part in ("template", "source", "target")
    ]
    with open(paths[0], "w") as file:
        file.write(template)
    with open(paths[1], "w") as file:
        file.write(document)
    command = xmlsec1(
        "--encrypt", "--pubkey-cert-pem", key.path.replace(".key", ".crt")
    )
    command += ["--session-key", SESSION_KEYS[data], "--xml-data", paths[1]]
    command += ["--node-xpath", f"//*[@ID='{node_id}']", "--output", paths[2], paths[0]]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise RuntimeError(
            f"xmlsec1 --encrypt failed for {node_id}: {result.stderr[-2000:]}"
        )
    with open(paths[2]) as file:
        output = file.read()
    for path in paths:
        os.remove(path)
    return output


def encrypt_bytes(plain, key, data=AES128_CBC, transport=RSA_OAEP):
    """An xenc:EncryptedData of type Element with the bytes `plain`, for `key`. Returns text.

    The bytes can be any data, also data that is not XML: a test of the answer for each
    cause of a failed decryption.
    """
    global _counter
    _counter += 1
    template = (
        f'<xenc:EncryptedData {XENC} xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="ED{_counter}"'
        ' Type="http://www.w3.org/2001/04/xmlenc#Element">'
        f'<xenc:EncryptionMethod Algorithm="{data}"/><ds:KeyInfo><xenc:EncryptedKey Id="EK{_counter}">'
        f'<xenc:EncryptionMethod Algorithm="{transport}"/>'
        "<xenc:CipherData><xenc:CipherValue/></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo>"
        "<xenc:CipherData><xenc:CipherValue/></xenc:CipherData></xenc:EncryptedData>"
    )
    paths = [
        os.path.join(DIRECTORY, f"encrypt-{_counter}-{part}")
        for part in ("template.xml", "source.bin", "target.xml")
    ]
    with open(paths[0], "w") as file:
        file.write(template)
    with open(paths[1], "wb") as file:
        file.write(plain.encode() if isinstance(plain, str) else plain)
    command = xmlsec1(
        "--encrypt", "--pubkey-cert-pem", key.path.replace(".key", ".crt")
    )
    command += ["--session-key", SESSION_KEYS[data], "--binary-data", paths[1]]
    command += ["--output", paths[2], paths[0]]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"xmlsec1 --encrypt failed: {result.stderr[-2000:]}")
    with open(paths[2]) as file:
        output = file.read()
    for path in paths:
        os.remove(path)
    # xmlsec1 writes an XML declaration before the element.
    return output[output.index("<xenc:EncryptedData") :]


EC_CURVE_OIDS = {
    "urn:oid:1.2.840.10045.3.1.7": "2a8648ce3d030107",
    "urn:oid:1.3.132.0.34": "2b81040022",
    "urn:oid:1.3.132.0.35": "2b81040023",
}


def _der(tag, content):
    length = len(content)
    if length < 128:
        encoded = bytes([length])
    else:
        body = length.to_bytes((length.bit_length() + 7) // 8, "big")
        encoded = bytes([0x80 | len(body)]) + body
    return bytes([tag]) + encoded + content


def _ec_public_key_pem(curve_uri, point):
    """A SubjectPublicKeyInfo PEM for an uncompressed EC point on a named curve."""
    oid = bytes.fromhex(EC_CURVE_OIDS[curve_uri])
    algorithm = _der(
        0x30, _der(0x06, bytes.fromhex("2a8648ce3d0201")) + _der(0x06, oid)
    )
    spki = _der(0x30, algorithm + _der(0x03, b"\x00" + point))
    return (
        "-----BEGIN PUBLIC KEY-----\n"
        + base64.b64encode(spki).decode()
        + "\n-----END PUBLIC KEY-----\n"
    )


def ecdh_unwrap(document, key):
    """The session key of an ECDH-ES xmlenc11 message, derived with the openssl command.

    The key agreement (ECDH on the named curve of the message), ConcatKDF and AES key
    unwrap are independent of the libraries of saml-glovebox. It returns the session key bytes;
    the content is AES-GCM and is not decrypted here.
    """
    params = re.search(r"<(?:\w+:)?ConcatKDFParams([^>]*)>", document, flags=re.S)
    if params is None:
        raise ValueError("the document has no ConcatKDFParams")
    attributes = dict(re.findall(r'(\w+)="([^"]*)"', params.group(1)))
    digest_name = re.search(
        r"<(?:\w+:)?DigestMethod[^>]*Algorithm=\"[^\"]*#(sha256|sha384|sha512)\"",
        document,
    )
    if digest_name is None:
        raise ValueError("the document has no SHA-2 KDF digest")
    digest = getattr(hashlib, digest_name.group(1))
    curve = re.search(r'<(?:\w+:)?NamedCurve[^>]*URI="([^"]+)"', document)
    point_text = re.search(
        r"<(?:\w+:)?PublicKey>(.*?)</(?:\w+:)?PublicKey>", document, flags=re.S
    )
    if curve is None or point_text is None or curve.group(1) not in EC_CURVE_OIDS:
        raise ValueError("the document has no EC public key of the eIDAS profile")
    point = base64.b64decode(point_text.group(1))
    values = re.findall(
        r"<(?:\w+:)?CipherValue>(.*?)</(?:\w+:)?CipherValue>", document, flags=re.S
    )
    if len(values) != 2:
        raise ValueError(
            "the document does not have one encrypted key and one cipher text"
        )
    wrapped = base64.b64decode(values[0])
    content_method = re.search(
        r'<(?:\w+:)?EncryptionMethod[^>]*Algorithm="[^"]*#(aes128|aes256)-gcm"',
        document,
    )
    if content_method is None:
        raise ValueError("the ECDH-ES content is not AES-GCM with 128 or 256 bits")
    key_bits = 128 if content_method.group(1) == "aes128" else 256
    with tempfile.TemporaryDirectory(prefix="saml-glovebox-ecdh-") as directory:
        public_key = os.path.join(directory, "originator.pem")
        secret = os.path.join(directory, "secret")
        with open(public_key, "w") as file:
            file.write(_ec_public_key_pem(curve.group(1), point))
        result = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-derive",
                "-inkey",
                key.path,
                "-peerkey",
                public_key,
                "-out",
                secret,
            ],
            capture_output=True,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"openssl cannot derive the secret: {result.stderr[-2000:]}"
            )
        with open(secret, "rb") as file:
            shared = file.read()
        fixed = b"".join(
            bytes.fromhex(attributes.get(name, ""))
            for name in [
                "AlgorithmID",
                "PartyUInfo",
                "PartyVInfo",
                "SuppPubInfo",
                "SuppPrivInfo",
            ]
        )
        derived = b""
        counter = 1
        while len(derived) < key_bits // 8:
            derived += digest(counter.to_bytes(4, "big") + shared + fixed).digest()
            counter += 1
        kek = derived[: key_bits // 8]
        wrapped_path = os.path.join(directory, "wrapped")
        with open(wrapped_path, "wb") as file:
            file.write(wrapped)
        wrap = "aes-128-wrap" if key_bits == 128 else "aes-256-wrap"
        result = subprocess.run(
            [
                "openssl",
                "enc",
                "-d",
                "-" + wrap,
                "-K",
                kek.hex(),
                "-iv",
                "a6a6a6a6a6a6a6a6",
                "-in",
                wrapped_path,
            ],
            capture_output=True,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"openssl cannot unwrap the session key: {result.stderr[-2000:]}"
            )
        return result.stdout


def _openssl_oaep_options():
    return [
        "-pkeyopt",
        "rsa_padding_mode:oaep",
        "-pkeyopt",
        "rsa_oaep_md:sha256",
        "-pkeyopt",
        "rsa_mgf1_md:sha256",
    ]


def oaep_sha256_unwrap(document, key):
    """The session key of an xmlenc11#rsa-oaep message, unwrapped with the openssl command.

    The RSA-OAEP unwrap is independent of the libraries of saml-glovebox. The content is AES-GCM
    and is not decrypted here.
    """
    values = re.findall(
        r"<(?:\w+:)?CipherValue>(.*?)</(?:\w+:)?CipherValue>", document, flags=re.S
    )
    if len(values) != 2:
        raise ValueError(
            "the document does not have one encrypted key and one cipher text"
        )
    wrapped = base64.b64decode(values[0])
    with tempfile.TemporaryDirectory(prefix="saml-glovebox-oaep-") as directory:
        wrapped_path = os.path.join(directory, "wrapped")
        session_key = os.path.join(directory, "session-key")
        with open(wrapped_path, "wb") as file:
            file.write(wrapped)
        result = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-decrypt",
                "-inkey",
                key.path,
                *_openssl_oaep_options(),
                "-in",
                wrapped_path,
                "-out",
                session_key,
            ],
            capture_output=True,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"openssl cannot unwrap the key: {result.stderr[-2000:]}"
            )
        with open(session_key, "rb") as file:
            return file.read()


SP = "https://sp.example.org/sp"
ACS = "https://sp.example.org/acs"
BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"
PERSISTENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
PASSWORD = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"


def utc(offset_seconds=0):
    """A time in UTC as SAML text: the present time plus `offset_seconds`."""
    import time

    return time.strftime(
        "%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + offset_seconds)
    )


def login_assertion(
    assertion_id="_a1",
    signature="",
    issuer=IDP,
    request_id="_request1",
    recipient=ACS,
    audience=SP,
    name_id="u7x2k",
    issued=0,
    not_before=-60,
    not_on_or_after=300,
    confirmation_not_on_or_after=300,
    attributes=None,
    conditions=None,
    subject=None,
    statements=None,
    more="",
):
    """A saml:Assertion as an identity provider makes it for a web browser login."""
    in_response_to = f' InResponseTo="{request_id}"' if request_id else ""
    if subject is None:
        subject = (
            f'<saml:Subject><saml:NameID Format="{PERSISTENT}" SPNameQualifier="{SP}">{name_id}</saml:NameID>'
            f'<saml:SubjectConfirmation Method="{BEARER}"><saml:SubjectConfirmationData Recipient="{recipient}"'
            f' NotOnOrAfter="{utc(confirmation_not_on_or_after)}"{in_response_to} Address="192.0.2.1"/>'
            "</saml:SubjectConfirmation></saml:Subject>"
        )
    if conditions is None:
        conditions = (
            f'<saml:Conditions NotBefore="{utc(not_before)}" NotOnOrAfter="{utc(not_on_or_after)}">'
            f"<saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction>"
            "</saml:Conditions>"
        )
    if statements is None:
        statements = (
            f'<saml:AuthnStatement AuthnInstant="{utc(-5)}" SessionIndex="_s1">'
            f"<saml:AuthnContext><saml:AuthnContextClassRef>{PASSWORD}</saml:AuthnContextClassRef>"
            "</saml:AuthnContext></saml:AuthnStatement>"
        )
    if attributes is None:
        attributes = (
            '<saml:Attribute Name="urn:oid:1.3.6.1.4.1.5923.1.1.1.6" FriendlyName="eduPersonPrincipalName"'
            ' NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">'
            "<saml:AttributeValue>alice@example.edu</saml:AttributeValue></saml:Attribute>"
        )
    statement = (
        f"<saml:AttributeStatement>{attributes}</saml:AttributeStatement>"
        if attributes
        else ""
    )
    return (
        f'<saml:Assertion ID="{assertion_id}" Version="2.0" IssueInstant="{utc(issued)}">'
        f"<saml:Issuer>{issuer}</saml:Issuer>{signature}{subject}{conditions}{more}{statements}{statement}"
        "</saml:Assertion>"
    )


def login_response(
    content,
    response_id="_r1",
    signature="",
    issuer=IDP,
    request_id="_request1",
    destination=ACS,
    status=SUCCESS,
    status_content="",
    issued=0,
    extensions="",
):
    """A samlp:Response as an identity provider makes it for a web browser login."""
    attributes = ""
    if request_id:
        attributes += f' InResponseTo="{request_id}"'
    if destination:
        attributes += f' Destination="{destination}"'
    issuer_element = (
        f"<saml:Issuer>{issuer}</saml:Issuer>" if issuer is not None else ""
    )
    return (
        f'<samlp:Response {NAMESPACES} xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"'
        ' xmlns:xs="http://www.w3.org/2001/XMLSchema"'
        f' ID="{response_id}" Version="2.0" IssueInstant="{utc(issued)}"{attributes}>'
        f"{issuer_element}{signature}{extensions}"
        f'<samlp:Status><samlp:StatusCode Value="{status}">{status_content}</samlp:StatusCode></samlp:Status>'
        f"{content}</samlp:Response>"
    )


SSO = "https://idp.example.org/sso"
RSA_SHA256_QUERY = RSA_SHA256
ECDSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"


def authn_request(
    request_id="_q1",
    issuer=SP,
    destination=SSO,
    attributes="",
    signature="",
    content="",
    issued=0,
):
    """A samlp:AuthnRequest as a service provider makes it."""
    destination_attribute = f' Destination="{destination}"' if destination else ""
    return (
        f'<samlp:AuthnRequest {NAMESPACES} ID="{request_id}" Version="2.0" IssueInstant="{utc(issued)}"'
        f"{destination_attribute}{attributes}><saml:Issuer>{issuer}</saml:Issuer>{signature}{content}"
        "</samlp:AuthnRequest>"
    )


def logout_request(
    request_id="_l1",
    issuer=IDP,
    destination="https://sp.example.org/slo",
    signature="",
    name_id="u7x2k",
    content=None,
    attributes="",
    issued=0,
):
    """A samlp:LogoutRequest."""
    if content is None:
        content = f'<saml:NameID Format="{PERSISTENT}">{name_id}</saml:NameID><samlp:SessionIndex>_s1</samlp:SessionIndex>'
    destination_attribute = f' Destination="{destination}"' if destination else ""
    return (
        f'<samlp:LogoutRequest {NAMESPACES} ID="{request_id}" Version="2.0" IssueInstant="{utc(issued)}"'
        f"{destination_attribute}{attributes}><saml:Issuer>{issuer}</saml:Issuer>{signature}{content}"
        "</samlp:LogoutRequest>"
    )


def logout_response(
    response_id="_l2",
    issuer=IDP,
    destination="https://sp.example.org/slo",
    signature="",
    in_response_to="_out1",
    status=SUCCESS,
    issued=0,
):
    """A samlp:LogoutResponse."""
    destination_attribute = f' Destination="{destination}"' if destination else ""
    in_response_to_attribute = (
        f' InResponseTo="{in_response_to}"' if in_response_to else ""
    )
    return (
        f'<samlp:LogoutResponse {NAMESPACES} ID="{response_id}" Version="2.0" IssueInstant="{utc(issued)}"'
        f"{destination_attribute}{in_response_to_attribute}><saml:Issuer>{issuer}</saml:Issuer>{signature}"
        f'<samlp:Status><samlp:StatusCode Value="{status}"/></samlp:Status></samlp:LogoutResponse>'
    )


def deflate(document):
    """The value of SAMLRequest for the redirect binding, before percent-encoding."""
    import zlib

    if isinstance(document, str):
        document = document.encode()
    compressor = zlib.compressobj(9, zlib.DEFLATED, -15)
    return base64.b64encode(compressor.compress(document) + compressor.flush()).decode()


def deflate_large(prefix, zero_bytes, suffix):
    """deflate(prefix + zero_bytes zero bytes + suffix), compressed 1 MiB at a time: the
    zero bytes are never all in memory."""
    import zlib

    compressor = zlib.compressobj(9, zlib.DEFLATED, -15)
    chunk = b"\x00" * (1024 * 1024)
    parts = [compressor.compress(prefix)]
    for _ in range(zero_bytes // len(chunk)):
        parts.append(compressor.compress(chunk))
    parts.append(compressor.compress(b"\x00" * (zero_bytes % len(chunk))))
    parts.append(compressor.compress(suffix))
    parts.append(compressor.flush())
    return base64.b64encode(b"".join(parts)).decode()


def _der_to_raw(der, size):
    """An ECDSA signature in DER form to the two numbers r and s, each of `size` bytes."""
    # SEQUENCE { INTEGER r, INTEGER s }, with short lengths for the curves of the tests.
    position = 2 if der[1] < 0x80 else 2 + (der[1] & 0x7F)
    numbers = []
    for _ in range(2):
        length = der[position + 1]
        number = int.from_bytes(der[position + 2 : position + 2 + length], "big")
        numbers.append(number.to_bytes(size, "big"))
        position += 2 + length
    return numbers[0] + numbers[1]


def redirect_query(
    document,
    key=None,
    relay_state=None,
    algorithm=RSA_SHA256,
    field="SAMLRequest",
    quote=None,
):
    """The query string of the redirect binding for a message. With `key` it is signed.

    `quote` is the function that does the percent-encoding of one value.
    """
    import urllib.parse

    if quote is None:
        quote = lambda value: urllib.parse.quote(value, safe="")  # noqa: E731
    query = f"{field}={quote(deflate(document))}"
    if relay_state is not None:
        query += f"&RelayState={quote(relay_state)}"
    if key is None:
        return query
    query += f"&SigAlg={quote(algorithm)}"
    result = subprocess.run(
        ["openssl", "dgst", "-" + algorithm.rsplit("-", 1)[1], "-sign", key.path],
        input=query.encode(),
        capture_output=True,
        check=True,
    )
    signature = result.stdout
    if "ecdsa" in algorithm:
        signature = _der_to_raw(signature, 32)
    return query + "&Signature=" + quote(base64.b64encode(signature).decode())
