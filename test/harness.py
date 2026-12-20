"""Starts saml-glovebox for a test and speaks JSON-RPC with it."""

import atexit
import hashlib
import json
import os
import shutil
import subprocess
import tempfile

EXECUTABLE = os.environ.get("SAML_GLOVEBOX", "/usr/bin/saml-glovebox")
# The file of the executable. run_tests.py puts a program in front of it on a kernel with
# no Landlock, which gives `--sandbox syscalls` to each command of a mode.
EXECUTABLE_FILE = os.environ.get("SAML_GLOVEBOX_REAL", EXECUTABLE)

TEST_DIRECTORY = os.path.dirname(os.path.abspath(__file__))
REPOSITORY_DIRECTORY = os.path.dirname(TEST_DIRECTORY)


def schema_path(name):
    """Return the path of a schema file beside the tests or in the repository root."""
    beside_tests = os.path.join(TEST_DIRECTORY, name)
    if os.path.exists(beside_tests):
        return beside_tests
    return os.path.join(REPOSITORY_DIRECTORY, name)


# The command words of the role modes (SPECIFICATION.md, section 4.1).
SP_MODE = ["sp", "jsonrpc"]
IDP_MODE = ["idp", "jsonrpc"]
SERVE = SP_MODE
CHECK = ["sp", "check"]


def mode_word(*options):
    """Returns the role word for the descriptor in the options, or sp."""
    for index, option in enumerate(options):
        if option == "--descriptor" and index + 1 < len(options):
            try:
                with open(options[index + 1]) as file:
                    value = json.load(file)
                if value.get("role") == "idp":
                    return "idp"
            except (OSError, ValueError):
                pass
    return "sp"


def _mode_command(options):
    """Returns the role mode command for the descriptor option, or the sp mode."""
    for index, option in enumerate(options):
        if option == "--descriptor" and index + 1 < len(options):
            try:
                with open(options[index + 1]) as file:
                    value = json.load(file)
                if value.get("role") == "idp":
                    return IDP_MODE
            except (OSError, ValueError):
                pass
    return SP_MODE


MAX_REQUEST_BYTES = 4 * 1024 * 1024
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
EXIT_UNEXPECTED = 133

# The time in which saml-glovebox must refuse a message before it does the expensive work. It
# is more than the time of the refusal on a busy CI machine, and much less than the time
# of the expensive work.
QUICK_REFUSAL_SECONDS = 2.0

# Each error code of the interface, with the name that `data.reason` must have.
REASONS = {
    -32700: "parse_error",
    -32600: "invalid_request",
    -32601: "method_not_found",
    -32602: "invalid_params",
    -32603: "internal_error",
    -32001: "limit",
    -32002: "malformed",
    -32003: "signature",
    -32004: "metadata",
    -32005: "condition",
    -32006: "issuer",
    -32007: "unsupported",
    -32008: "status",
}


BINDING_POST = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
BINDING_REDIRECT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"

# The directory of the files that the tests make. It is deleted at the end of the tests.
_directory = tempfile.TemporaryDirectory(prefix="saml-glovebox-test-")
atexit.register(_directory.cleanup)
DIRECTORY = _directory.name
_keys = {}


def write_file(name, content):
    """Writes a file in the test directory and returns its path."""
    path = os.path.join(DIRECTORY, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    mode = "wb" if isinstance(content, bytes) else "w"
    with open(path, mode) as file:
        file.write(content)
    return path


class Key:
    """A private key file and its certificate, made with the openssl command."""

    def __init__(self, name, algorithm, days=30):
        self.algorithm = algorithm
        self.path = os.path.join(DIRECTORY, name + ".key")
        certificate_path = os.path.join(DIRECTORY, name + ".crt")
        self.certificate_path = certificate_path
        command = [
            "openssl",
            "req",
            "-x509",
            "-nodes",
            "-days",
            str(days),
            "-subj",
            "/CN=" + name,
        ]
        if algorithm.startswith("ec:"):
            command += [
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:" + algorithm[3:],
            ]
        else:
            command += ["-newkey", algorithm]
        command += ["-keyout", self.path, "-out", certificate_path]
        subprocess.run(command, check=True, capture_output=True)
        with open(certificate_path) as file:
            lines = file.read().splitlines()
        # The certificate as the content of ds:X509Certificate: base64 with no PEM lines.
        self.certificate = "".join(
            line for line in lines if not line.startswith("-----")
        )


def spki_sha256(path):
    """The SHA-256 of the DER SubjectPublicKeyInfo of the key file `path`, as 64 lowercase
    hexadecimal digits: the hash in the name of a key file (SPECIFICATION.md, section 10.1).
    """
    der = subprocess.run(
        ["openssl", "pkey", "-in", path, "-pubout", "-outform", "DER"],
        check=True,
        capture_output=True,
    ).stdout
    return hashlib.sha256(der).hexdigest()


def key_file_name(path):
    """The name of the key file `path` in a key directory."""
    return "spki-sha256-" + spki_sha256(path) + ".pem"


def key_directory(*paths):
    """A new key directory with a copy of each key file of `paths`, named by its hash, with
    the mode 0600. With no path, an empty directory."""
    directory = tempfile.mkdtemp(prefix="keys-", dir=DIRECTORY)
    for path in paths:
        copy = os.path.join(directory, key_file_name(path))
        shutil.copyfile(path, copy)
        os.chmod(copy, 0o600)
    return directory


def key_directory_with(path, content):
    """A new key directory with one file under the name of the key file `path`, and with
    `content`: a file whose text is not the key of its name."""
    directory = tempfile.mkdtemp(prefix="keys-", dir=DIRECTORY)
    copy = os.path.join(directory, key_file_name(path))
    with open(copy, "w") as file:
        file.write(content)
    os.chmod(copy, 0o600)
    return directory


def key(name, algorithm="rsa:2048", days=30):
    """The key with this name. It is made one time for all the tests."""
    if name not in _keys:
        _keys[name] = Key(name, algorithm, days)
    return _keys[name]


# The local descriptor is JSON (descriptor.schema.json). The functions that follow build it
# as data. The metadata of peers is XML: key_descriptor, sp_role, idp_role and
# entity_descriptor build it.

LOCAL_ENTITY_ID = "https://sp.example.org/sp"


def certificate_source(certificate):
    """The certificate of a key of the descriptor: the base64 text of its DER bytes."""
    return {"source": "inline", "der_base64": certificate}


def signing_key(certificate):
    """A key of the descriptor that signs."""
    return {"use": "signing", "certificate": certificate_source(certificate)}


def encryption_key(certificate, **methods):
    """A key of the descriptor that encrypts. `methods` are content_encryption_methods and
    key_transport_methods."""
    return {
        "use": "encryption",
        "certificate": certificate_source(certificate),
        **methods,
    }


def signing_and_encryption_key(certificate, **methods):
    """A key of the descriptor for the two uses: an md:KeyDescriptor with no use."""
    return {
        "use": "signing_and_encryption",
        "certificate": certificate_source(certificate),
        **methods,
    }


# The algorithm_support of an eIDAS descriptor (eidas-ALG-01): the methods of the
# signatures that the process makes with an EC key and with an RSA key.
EIDAS_ALGORITHM_SUPPORT = {
    "digest_methods": ["sha256"],
    "signing_methods": [{"method": "ecdsa-sha256"}, {"method": "rsa-pss-sha256"}],
}


def eidas_encryption_key(certificate):
    """A key of an eIDAS descriptor that encrypts, with the algorithms of eidas-ALG-01."""
    return encryption_key(
        certificate,
        content_encryption_methods=["aes256-gcm", "aes128-gcm"],
        key_transport_methods=["rsa-oaep-sha256"],
    )


def _descriptor(role, keys, entity_id, conforms_to, members):
    value = {
        "document": "saml-glovebox-descriptor",
        "version": 1,
        "protocol": "saml",
        "conforms_to": list(conforms_to),
        "role": role,
        "entity_id": entity_id,
        "keys": keys,
    }
    for name, member in members.items():
        if member is None:
            value.pop(name, None)
        else:
            value[name] = member
    return value


def sp_descriptor(keys, entity_id=LOCAL_ENTITY_ID, conforms_to=("web_sso",), **members):
    """The descriptor JSON of a service provider, as a dict. `keys` is the list of its keys.
    A member in `members` replaces the default one; None removes it."""
    defaults = {
        "authn_requests_signed": False,
        "want_assertions_signed": False,
        "assertion_consumer_services": {
            "default_index": 0,
            "endpoints": [
                {
                    "index": 0,
                    "binding": "post",
                    "location": "https://sp.example.org/acs",
                }
            ],
        },
        "single_logout_services": [
            {"binding": "redirect", "location": "https://sp.example.org/slo"}
        ],
    }
    return _descriptor("sp", keys, entity_id, conforms_to, {**defaults, **members})


def idp_descriptor(
    keys, entity_id=LOCAL_ENTITY_ID, conforms_to=("web_sso",), **members
):
    """The descriptor JSON of an identity provider, as a dict. `keys` is the list of its
    keys. A member in `members` replaces the default one; None removes it."""
    defaults = {
        "want_authn_requests_signed": False,
        "single_sign_on_services": [
            {"binding": "redirect", "location": "https://idp.example.org/sso"}
        ],
        "single_logout_services": [
            {
                "binding": "post",
                "location": "https://idp.example.org/slo",
                "response_location": "https://idp.example.org/slo-response",
            }
        ],
    }
    return _descriptor("idp", keys, entity_id, conforms_to, {**defaults, **members})


def descriptor_file(name, value):
    """Writes a descriptor (a dict, or JSON text) in the test directory and returns its
    path."""
    if not isinstance(value, (str, bytes)):
        value = json.dumps(value, indent=2) + "\n"
    return write_file(name, value)


def key_descriptor(certificate, use=None):
    """The XML of one md:KeyDescriptor."""
    use_attribute = f' use="{use}"' if use else ""
    return (
        f"<md:KeyDescriptor{use_attribute}><ds:KeyInfo><ds:X509Data><ds:X509Certificate>"
        f"{certificate}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"
    )


def sp_role(keys, attributes="", endpoints=None, extensions=""):
    """The XML of an md:SPSSODescriptor. `keys` is the XML of its key descriptors."""
    if endpoints is None:
        endpoints = (
            f'<md:SingleLogoutService Binding="{BINDING_REDIRECT}" Location="https://sp.example.org/slo"/>'
            f'<md:AssertionConsumerService Binding="{BINDING_POST}" Location="https://sp.example.org/acs"'
            ' index="0" isDefault="true"/>'
        )
    content = f"{keys}{endpoints}"
    if extensions:
        content = f"<md:Extensions>{extensions}</md:Extensions>{content}"
    return (
        '<md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"'
        f"{attributes}>{content}</md:SPSSODescriptor>"
    )


def idp_role(keys, attributes="", extensions=""):
    """The XML of an md:IDPSSODescriptor. `extensions` is the content of md:Extensions."""
    content = f"{keys}"
    if extensions:
        content = f"<md:Extensions>{extensions}</md:Extensions>{content}"
    return (
        '<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"'
        f"{attributes}>{content}"
        f'<md:SingleLogoutService Binding="{BINDING_POST}" Location="https://idp.example.org/slo"'
        ' ResponseLocation="https://idp.example.org/slo-response"/>'
        f'<md:SingleSignOnService Binding="{BINDING_REDIRECT}" Location="https://idp.example.org/sso"/>'
        "</md:IDPSSODescriptor>"
    )


def entity_descriptor(roles, entity_id="https://sp.example.org/sp"):
    """The XML of an md:EntityDescriptor with these role descriptors, as bytes."""
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"'
        f' xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="{entity_id}">'
        '<md:Extensions><x:Ignored xmlns:x="urn:example">content that the process ignores</x:Ignored>'
        f"</md:Extensions>{roles}"
        '<md:Organization><md:OrganizationName xml:lang="en">Example</md:OrganizationName>'
        "</md:Organization></md:EntityDescriptor>\n"
    ).encode()


def metadata_dir():
    """An empty directory for the metadata files of peers."""
    path = os.path.join(DIRECTORY, "metadata")
    os.makedirs(path, exist_ok=True)
    return path


def default_options():
    """The options of a correct start: a service provider with one key."""
    main = key("main")
    descriptor = descriptor_file(
        "default-sp.json", sp_descriptor([signing_and_encryption_key(main.certificate)])
    )
    return [
        "--descriptor",
        descriptor,
        "--active-keys",
        key_directory(main.path),
        "--metadata-dir",
        metadata_dir(),
    ]


class Process:
    """One saml-glovebox process. Use it in a `with` statement.

    The process starts with default_options() and then `options`. With entity=False it
    starts with `options` only. `user` is the number of the user and of the group of the process.
    """

    def __init__(
        self,
        *options,
        executable=EXECUTABLE,
        entity=True,
        environment=None,
        user=None,
        command=None,
    ):
        options = list(options)
        if entity:
            options = [*default_options(), *options]
        # The start now refuses an implicit metadata trust decision. The tests use the
        # unsigned source unless they name a trust option; the start tests use start() to
        # exercise the refusal itself.
        has_trust_option = any(
            option in ("--metadata-trust", "--metadata-trust-certificate")
            or option.startswith("--metadata-trust=")
            for option in options
        )
        # The modes feed and publish read no peer metadata and refuse the option.
        reads_metadata = command is None or command[0] not in ("feed", "publish")
        if reads_metadata and not has_trust_option:
            options.extend(["--metadata-trust", "source"])
        # stderr goes to a file and not to a pipe. A pipe that no one reads becomes full,
        # and then the process waits in the write of a log line and gives no response.
        if command is None:
            command = _mode_command(options)
        self.log_file = tempfile.TemporaryFile()
        self.closed_log = ""
        self.process = subprocess.Popen(
            [executable, *command, *options],
            env=environment,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self.log_file,
            user=user,
            group=user,
        )

    def __enter__(self):
        return self

    def __exit__(self, *exception):
        self.close()

    def send(self, data):
        """Writes bytes to the stdin of the process."""
        self.process.stdin.write(data)
        self.process.stdin.flush()

    def read_response(self):
        """Reads one response line. Returns the JSON value, or None at the end of stdout."""
        line = self.process.stdout.readline()
        if not line:
            return None
        return json.loads(line)

    def exchange(self, line):
        """Sends one request line (bytes, with no line feed) and returns the response."""
        self.send(line + b"\n")
        return self.read_response()

    def request(self, method, params=None, request_id=1):
        """Sends one correct request and returns the response."""
        message = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            message["params"] = params
        return self.exchange(json.dumps(message).encode())

    def close(self):
        """Closes stdin, waits for the end of the process and returns its exit status."""
        if self.process.stdin and not self.process.stdin.closed:
            try:
                self.process.stdin.close()
            except BrokenPipeError:
                pass
        try:
            status = self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            status = self.process.wait()
        if not self.process.stdout.closed:
            self.process.stdout.close()
        if not self.log_file.closed:
            # Keep the log for log_text after the file closes.
            self.log_file.seek(0)
            self.closed_log = self.log_file.read().decode()
            self.log_file.close()
        return status

    def log_text(self):
        """Waits for the end of the process and returns all that it wrote to stderr."""
        self.process.wait(timeout=10)
        if self.log_file.closed:
            return self.closed_log
        self.log_file.seek(0)
        return self.log_file.read().decode()

    def log_lines(self):
        """Closes the process and returns its log: the JSON objects of stderr."""
        self.close()
        return [json.loads(line) for line in self.log_text().splitlines()]


def check_response(test, response):
    """Checks that a response has the shape that each response must have."""
    test.assertIsInstance(response, dict)
    test.assertEqual(response.get("jsonrpc"), "2.0")
    test.assertIn("id", response)
    test.assertEqual(("result" in response) + ("error" in response), 1, response.keys())
    test.assertLessEqual(set(response), {"jsonrpc", "id", "result", "error"})
    if "error" in response:
        error = response["error"]
        test.assertEqual(set(error), {"code", "message", "data"})
        test.assertIn(error["code"], REASONS)
        test.assertEqual(error["data"]["reason"], REASONS[error["code"]])
        test.assertIsInstance(error["data"]["detail"], str)
        test.assertIsInstance(error["message"], str)
        # The words of `cause` and `check` and the other members are those of openrpc.json.
        # schema.py imports this module.
        import schema

        reference = {"$ref": "#/components/schemas/ErrorData"}
        test.assertEqual(schema.problems(error["data"], reference, "error.data"), [])


def check_error(test, response, code, detail, request_id=None):
    """Checks that a response is the error `code` with `data.detail`."""
    check_response(test, response)
    test.assertIn("error", response, response)
    test.assertEqual(response["error"]["code"], code, response)
    test.assertEqual(response["error"]["data"]["detail"], detail, response)
    test.assertEqual(response["id"], request_id)
