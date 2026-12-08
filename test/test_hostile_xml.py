"""Tests of hostile XML at the JSON-RPC boundary: the process never processes a document
type declaration and never loads an external resource. SPECIFICATION.md, section 6.3.

The process refuses each document type declaration before the parser gets the bytes, and
the parser of libxml2 has no option that loads a DTD, substitutes an entity or loads an
external entity, and a loader that refuses each resource (src/libraries.cpp). Each test
has a marker file on the disk. A document names the file, and the response must not have
its text.
"""

import json
import os
import tempfile
import unittest

from harness import check_error
from saml import authn_request
from test_requests import RequestTestCase
from test_response import ResponseTestCase

MARKER = "saml-glovebox-marker-7b1f0c2e"


def attribute(value):
    """A saml:Attribute with one value, with the XML `value` as it is."""
    return (
        '<saml:Attribute Name="a"><saml:AttributeValue>'
        + value
        + "</saml:AttributeValue></saml:Attribute>"
    )


class MarkerFile:
    """A file with MARKER as its text, for a document that names it."""

    def __init__(self):
        self.directory = tempfile.mkdtemp(prefix="hostile-")
        self.path = os.path.join(self.directory, "marker.txt")
        with open(self.path, "w") as file:
            file.write(MARKER)
        self.url = "file://" + self.path

    def remove(self):
        os.remove(self.path)
        os.rmdir(self.directory)


class HostileResponseTest(ResponseTestCase):
    def setUp(self):
        super().setUp()
        self.marker = MarkerFile()
        self.addCleanup(self.marker.remove)

    def assert_refused(self, document, detail):
        response = self.verify(document)
        check_error(self, response, -32002, detail, request_id=1)
        self.assertNotIn(MARKER, json.dumps(response))

    def with_entity(self):
        """A signed response whose attribute value refers to the entity `x`. The reference
        is put in after the signature: the signer refuses an entity with no declaration.
        """
        document = self.signed({"attributes": attribute("entity-reference")})
        return document.replace("entity-reference", "&x;", 1)

    def test_internal_entity(self):
        declaration = '<!DOCTYPE samlp:Response [<!ENTITY x "evil">]>'
        self.assert_refused(declaration + self.with_entity(), "doctype")

    def test_external_entity(self):
        for url in (self.marker.url, "file:///etc/passwd"):
            with self.subTest(url=url):
                declaration = f'<!DOCTYPE samlp:Response [<!ENTITY x SYSTEM "{url}">]>'
                self.assert_refused(declaration + self.with_entity(), "doctype")

    def test_parameter_entity(self):
        declaration = (
            f'<!DOCTYPE samlp:Response [<!ENTITY % p SYSTEM "{self.marker.url}"> %p;]>'
        )
        self.assert_refused(declaration + self.signed(), "doctype")

    def test_external_subset(self):
        declaration = f'<!DOCTYPE samlp:Response SYSTEM "{self.marker.url}">'
        self.assert_refused(declaration + self.signed(), "doctype")

    def test_undeclared_entity(self):
        self.assert_refused(self.with_entity(), "not_xml")

    def test_xinclude_is_not_processed(self):
        include = (
            '<xi:include xmlns:xi="http://www.w3.org/2001/XInclude" '
            f'href="{self.marker.url}" parse="text"/>'
        )
        result = self.result(self.signed({"attributes": attribute(include)}))
        # The element stays data: the text of the file is not in the result.
        text = json.dumps(result)
        self.assertNotIn(MARKER, text)
        self.assertIn(self.marker.url, text)

    def test_xpointer_reference(self):
        document = self.signed().replace(
            'URI="#_a1"', "URI=\"#xpointer(id('_a1'))\"", 1
        )
        self.assertIn("xpointer", document)
        response = self.verify(document)
        self.assertIn("error", response, response)
        self.assertNotIn(MARKER, json.dumps(response))


class HostileRequestTest(RequestTestCase):
    def setUp(self):
        super().setUp()
        self.marker = MarkerFile()
        self.addCleanup(self.marker.remove)

    def test_document_type_in_a_request(self):
        for declaration in (
            '<!DOCTYPE samlp:AuthnRequest [<!ENTITY x "evil">]>',
            f'<!DOCTYPE samlp:AuthnRequest [<!ENTITY x SYSTEM "{self.marker.url}">]>',
            f'<!DOCTYPE samlp:AuthnRequest [<!ENTITY % p SYSTEM "{self.marker.url}"> %p;]>',
        ):
            with self.subTest(declaration=declaration):
                response = self.post(declaration + authn_request())
                check_error(self, response, -32002, "doctype", request_id=1)
                self.assertNotIn(MARKER, json.dumps(response))


if __name__ == "__main__":
    unittest.main()
