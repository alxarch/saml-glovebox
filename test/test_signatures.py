"""Tests of the signature rules of an incoming message: SPECIFICATION.md, sections 6.3 to 6.5
and section 9.

The tests use the method test.verify_signatures of the test executable, which gives what the
verification found.
"""

import base64
import os
import time
import unittest

import saml
from harness import (
    QUICK_REFUSAL_SECONDS,
    TEST_EXECUTABLE,
    Process,
    check_error,
    entity_descriptor,
    idp_role,
    key,
    key_descriptor,
    sp_role,
)
from saml import (
    IDP,
    assertion,
    encode,
    fake_signature,
    response,
    sign,
    sign_node,
    signature_template,
    transform,
)


def verify(document, *options, **params):
    """Sends one message to a new process and returns the response."""
    with Process(*options, executable=TEST_EXECUTABLE) as process:
        return process.request(
            "test.verify_signatures", {"saml_response": encode(document), **params}
        )


class SignatureTestCase(unittest.TestCase):
    def setUp(self):
        self.main = key("main")
        self.idp = key("idp")
        self.other = key("other")
        saml.clear_metadata()
        saml.write_metadata([self.idp])

    def signed_response(self, content="", **options):
        return sign(
            response(content, signature=signature_template("_r1"), **options),
            self.idp,
            "_r1",
        )

    def signed_assertion(self, assertion_id="_a1", **options):
        document = assertion(
            assertion_id, signature=signature_template(assertion_id), **options
        )
        return sign(response(document), self.idp, assertion_id)

    def assert_refused(self, result, code, detail):
        check_error(self, result, code, detail, 1)

    def result(self, document, *options, **params):
        result = verify(document, *options, **params)
        self.assertIn("result", result, result)
        return result["result"]




















if __name__ == "__main__":
    unittest.main()
