// The signed SAML messages and the local process files of the C++ tests.
// They are made by test/saml.py and the test helpers. Do not edit them by hand.
#pragma once

inline constexpr char SIGNED_RESPONSE[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_r1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>mtdu7seoybJ8kdn5H7IeUsZ28obZsXkU3qug3TyQIL4=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>xFAzYKbuI2f0HFojZIjSlw5vXVB5W1OVXqyhR/bYDD3p9ah2p/XzjKJtCSKrDbLy
SMrDrTmQEyH+Ici/biJM7nM2PtUYpNaNYkUkKyaO6hH+JCH2C6+RA4r/nPZJCCNi
T2QpCuXUq9MrbpSIDMGex0ljn3XcSgMGhIigrKmBio8tpuW7hJZ2yHTnz4tJHK7W
AofB2qJBXYdz/UhbNlE6bvTrJ13qaqsizQqXyoveNyzNHTfia+mIzowO8ognjWhp
LSaV6HI7bUTkFLdJrDSYU+dHBjljQIEdUHR4UMCoTkhHlZJKJ3E781NkIqzHmuHq
nRJF/R53WSKFRCXwsHFATw==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>user@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_ASSERTION[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_a1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>ztvqtrBQO8q720uDklqHeMve9eWu0Eas7cqMOVedCLE=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>yjZhrSQKHTt9i+Vy1H38kvqyol1N+Gq9/v5XYCoURvPfeSCAfctYbsI5N8StPICK
MWRsQTOIzbfPcR0Z7XSLhoRNQR09pSVe8pO9YQKe7d1zpyeExTFyoOQsW4CXdBsJ
/I2K+Or3Q0dZ/k1aRYedbLjxd/s5uirMG74SRBVIuwQB0o2cBx7GcXJ5ec1WJUeA
zsMgdeI8YgSR4bSEC5CZC+uZ3mRc6yo8u5Aa63QGMPhQp5PoPsXvowS51KP9AnKM
iKx7WEQIZ52/KkuiWZCdELsQLoS3a45AY9ITvwh0YwINOzNYQ7SMP9wp8eFrQ8Gq
aXIQvR0NjcFE4ZtZfjKGYA==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>user@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_RESPONSE_OTHER_ASSERTION[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_r1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>16TzRwc2uwewG/VdAKMAGumMBJJFOtThg8xQsBpGWBY=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>OmfqHGHR7jhSM5RWEDdJqBZbrGF2mC12/q7GWRkU2ShpsFc8+kSzjbZ2KUSpZLMe
UKS/HaWcUjXvEQ/4N8jPi1LLdNvKM1SK3IN03Z/u9DEg1lGzamKC1gWatFEV54l4
+oz8QuFzNjh5w2vsswSjwDH2F3Pk9HOKjXo5ofB9uTqCqp3PYEhgeZSFt1nY643M
jx4DAqtjlEWSCpo5HRVdKgzecAipOPr70u/oAFPOYoiYHCbWameuo2ysAWukeopl
IcG0ZEPhd9z5QYw1m7J0gSdcLstxsC22DPbG4RnyG9N6ZThrAISVsuHuPYmPPZwS
pff/2g+3PqcehxY1tAqxLg==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://other.example.org/idp</saml:Issuer><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>user@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_RESPONSE_ISSUER_FORMAT[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer Format="urn:oasis:names:tc:SAML:2.0:nameid-format:entity">https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_r1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>JjQpoN31uzvRX2lhFQVyBo5f8i58qBP6XGaJP4Rygdk=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>MuUki1v69XugFIHDuZiFywEpL2SWGtLpLLheFG7N0Kt4tHDPDCGz2uoJIAie64SC
j214lAb3DWaMxLsxiYrzDUdyd7S4AhQkxQqQnuDPHdWhD1/p5xb1sL/2YuDyCJi1
Mr8aeylvdIIBwxo6/24i9JROCQKFQlWV2JoVrCI0nnL6aUS2A5lA7GmFOZe2GT8W
H341R90ulwf8aCkE5lrI9qo4NXOr4w3vBt31Jfnk7YbrlKfsGJKv2BZPYRw3QGkA
cdGdocZ4/TvCsbw0eprjHmrXeUN4O73v2SMF1VWiwI1Q97X3gVoh9byQjNvJUMaV
lr/0Sm2/6hE4mUMgBySikg==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_ASSERTION_ADVICE[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_a1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>Q47EEhURtdZ0xTcTGL2z/ygUe0hVklCWCj+5Vpt6hWc=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>ybEt9QALogChV4pEsF4OfnQ8tF7sOVBKZXCodJvaR36nP+CWFGF0sGOoLHmGzpxZ
mt/eWt8zITe2d05AYGZ/SeowjCbunfmdf8amdLSKZOfwwdRxlS8d61IlpfaZHHan
AEhKRqpnCttM4Vxn4O6E/L0ioR+TMW9w5FgbIB8FI9IOAxtHBqWwt0ZxUvpbwnof
RmrW0uu10TJu18MBPrC5NJAFQWGGpy68143wMpPdRLrjmF9EC5xsZvy68wM3GfgC
8LDcpmKpO0DvVzFwE2cBrxV3bQH4wqVbjrVxnqtAFCLzD5gIO6hs+X8ZLoKYgJDA
ppgrOMkfd4UPEXvme+RDRA==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><saml:Advice><saml:Assertion ID="_advice" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>advice@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></saml:Advice><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>user@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_ASSERTION_BAD_ADVICE[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_a1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>Xnomog5t0WrsYleDFHsWrX/8cprCDdL7BcvK1j/2OsI=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>WQD6X+4xOx/D1Z680eJsE7IJuVfyijiKOJysOtFfOkl2CK2ycESIKI+dYqMeyRY2
cqD2CMIPp9Nn0v6J9nfUjElAtY21McNQAGUDcIvGItBbCPhqKdSu+q1uysZUoiju
QkOuS2PDpRtnjo3dTJaBErlR/OUZ0Pfz5OixLGFYIvJ5LS6r2I4zyMZkbd0cLGkD
0zGhhstlDsiTpRkMjld2RYJlrKy5+ipAm/44r6JST/QUVEOCd3s4gfZ7rZnSJ6S4
gn+mIL0WvJe/9Mnx4BNc2SrzhnvWMz2/Qy7q/IzUx9z/5ORKV6uCab99vEHxMVEQ
EXQm7BhNxcjG/esSyvXLaw==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><saml:Advice><saml:Assertion ID="_advice" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_advice"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>advice@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></saml:Advice><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>user@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char CERTIFICATE[] = R"SAMLFIXTURE(MIIDDzCCAfegAwIBAgIUaTYe4u88HYdxHAABUrUycl9h98AwDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLZml4dHVyZS1pZHAwIBcNMjYxMjE1MTkzMjQyWhgPMjEyNjExMjExOTMyNDJaMBYxFDASBgNVBAMMC2ZpeHR1cmUtaWRwMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA9mn6ptG2QIgZgFYRH35ZPxHsMXlMwReOhvnG0NFLC0R+1K9gPR5mm774wtbrbeOp0vrVPNYd+VZzhYqpLKFYfqF/4Gjp78fpxj79GDvyJdP8H14U3NtL3swF8ZMnYLO0wNnlDgllm7RoiwIWhYNDPvUP4kJfw581nbStenRkA1R/NuQZ9j0hHFV9aowLdZQb0wNLWVNwDnp5EWLBF0/W+RiP5rKMOg6zUBvH3Zx2CPHZkemU7rmPlJVRb2bJ1TEItDklc9C+QHT1NtNurwoAlXnUVf2aaaqvHQ/ge7y29Cha1aLzRB5PEoLqALQZP9oSg+zuL9UXva54YuKhyw49cwIDAQABo1MwUTAdBgNVHQ4EFgQUy+Ny31YYDPIzBqZvSF7YlmeS0fswHwYDVR0jBBgwFoAUy+Ny31YYDPIzBqZvSF7YlmeS0fswDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEA2CYs4c5J9Yu1AQ+MAnMbTvI9XgJmvUHTgTUtNFEBFZLsuifXP0xGPD9NJYHlPlIcGNxYm3onLBmvWfj6EUk4eonV/E5j02fR10caUd0qihHt6331JaWaDxIJcwsfUYN4h9JFkKMdc9f0za0zRcy895ktX4pEG0y/zqF8VD5KIhz4QDwKs8FLFeIqEWmpiCCkxqbUaJKNyyYBJlHD/ImNi7jEbVVv9HWQgg/OwU+MyVsU7H4pZxBL9/Fp5v3cznYAbYkhtHYccfVBW2IK8IJDImqqKT/0FnS4DWizParPEGHt0SUn1cYtIKe1x527HFM7q8G9wCd/SHDxXsfYqm+TvA==)SAMLFIXTURE";

inline constexpr char LOCAL_DESCRIPTOR[] = R"SAMLFIXTURE({
  "document": "saml-glovebox-descriptor",
  "version": 1,
  "protocol": "saml",
  "conforms_to": [
    "web_sso"
  ],
  "role": "sp",
  "entity_id": "https://sp.example.org/sp",
  "keys": [
    {
      "use": "signing",
      "certificate": {
        "source": "inline",
        "der_base64": "MIIDDzCCAfegAwIBAgIUaTYe4u88HYdxHAABUrUycl9h98AwDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLZml4dHVyZS1pZHAwIBcNMjYxMjE1MTkzMjQyWhgPMjEyNjExMjExOTMyNDJaMBYxFDASBgNVBAMMC2ZpeHR1cmUtaWRwMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA9mn6ptG2QIgZgFYRH35ZPxHsMXlMwReOhvnG0NFLC0R+1K9gPR5mm774wtbrbeOp0vrVPNYd+VZzhYqpLKFYfqF/4Gjp78fpxj79GDvyJdP8H14U3NtL3swF8ZMnYLO0wNnlDgllm7RoiwIWhYNDPvUP4kJfw581nbStenRkA1R/NuQZ9j0hHFV9aowLdZQb0wNLWVNwDnp5EWLBF0/W+RiP5rKMOg6zUBvH3Zx2CPHZkemU7rmPlJVRb2bJ1TEItDklc9C+QHT1NtNurwoAlXnUVf2aaaqvHQ/ge7y29Cha1aLzRB5PEoLqALQZP9oSg+zuL9UXva54YuKhyw49cwIDAQABo1MwUTAdBgNVHQ4EFgQUy+Ny31YYDPIzBqZvSF7YlmeS0fswHwYDVR0jBBgwFoAUy+Ny31YYDPIzBqZvSF7YlmeS0fswDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEA2CYs4c5J9Yu1AQ+MAnMbTvI9XgJmvUHTgTUtNFEBFZLsuifXP0xGPD9NJYHlPlIcGNxYm3onLBmvWfj6EUk4eonV/E5j02fR10caUd0qihHt6331JaWaDxIJcwsfUYN4h9JFkKMdc9f0za0zRcy895ktX4pEG0y/zqF8VD5KIhz4QDwKs8FLFeIqEWmpiCCkxqbUaJKNyyYBJlHD/ImNi7jEbVVv9HWQgg/OwU+MyVsU7H4pZxBL9/Fp5v3cznYAbYkhtHYccfVBW2IK8IJDImqqKT/0FnS4DWizParPEGHt0SUn1cYtIKe1x527HFM7q8G9wCd/SHDxXsfYqm+TvA=="
      }
    }
  ],
  "authn_requests_signed": false,
  "want_assertions_signed": false,
  "assertion_consumer_services": {
    "default_index": 0,
    "endpoints": [
      {
        "index": 0,
        "binding": "post",
        "location": "https://sp.example.org/acs"
      }
    ]
  },
  "single_logout_services": [
    {
      "binding": "redirect",
      "location": "https://sp.example.org/slo"
    }
  ]
})SAMLFIXTURE";

inline constexpr char LOCAL_KEY[] = R"SAMLFIXTURE(-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQD2afqm0bZAiBmA
VhEfflk/EewxeUzBF46G+cbQ0UsLRH7Ur2A9HmabvvjC1utt46nS+tU81h35VnOF
iqksoVh+oX/gaOnvx+nGPv0YO/Il0/wfXhTc20vezAXxkydgs7TA2eUOCWWbtGiL
AhaFg0M+9Q/iQl/DnzWdtK16dGQDVH825Bn2PSEcVX1qjAt1lBvTA0tZU3AOenkR
YsEXT9b5GI/msow6DrNQG8fdnHYI8dmR6ZTuuY+UlVFvZsnVMQi0OSVz0L5AdPU2
026vCgCVedRV/Zppqq8dD+B7vLb0KFrVovNEHk8SguoAtBk/2hKD7O4v1Re9rnhi
4qHLDj1zAgMBAAECggEAE4Keovi1ynQ8OKoX3vt9C35ayiwFhMBdu5gpQr1fiLva
ovJj11MB4tEDF0I3D9NXzemoWpHFe8l5ihhJfswjmpsk6drEswSMIPM5zOJqMM6R
BtbHJhmC71gOHGt/UavI4wAdn7fkwKhPIrp+mAGloGV85XhF5tJDR4JXvftbM9wk
EzgLdR7cTjdsNIOYrzLWg+ZKI99opDws7nFdfLGfbJp7tzMGFN3gVeXFYAEwK8FV
AVaRiW4HN3l0aIXRXQBMyVo/EySZGu5QTcUCuTzWJ61MsQC6RHVbOK0MhGq0+fZG
pJnDOhblQHgTNJCwyQ3cTs9+wOO9gxccHZEw8ZO3mQKBgQD/UpNt2D7Etr3pqcPg
ImpO0Zb1FUfPjXLNi/gkuTGQL6Z36lg48m5cj0D7vGJHTyfjAGxnsftqcT47UTZJ
voSqZQanLBl/ui3pAWicbkNp7c/D+n3NJjah7ZP6EVY6eFabbs8aN4snMNpknkk3
b184M1Ca3z+qX7gL5I2/gA7P9QKBgQD3EVopH82laLav0+8JGKzl+2n3iMqgkiiE
3HpzaqTbX4cYP4LEKfpdkp9VyS+EeRXzefomFXGxbCAuo3tY7OcvtG5qFTZ3oOXY
jPi78PkjPBdfU/rH7RYI16d0FUlCreHNEtbRA8mBmqYeoxnbQ/EKupecXHL4sqPs
4SJ80nB+xwKBgQDiyhGEf5F5oCze8dm4LDmrm0Xwmp93v9fatlqLHCjnPzwpxfHp
W4YmF2UMdlABsVDntQeVsCV3bfFuNPv40w76X9RiB6z6pICFOKgYU2T0IbXsCYNX
B3t9qA9KD749H4kmdW3mhrHG9QD4YRT99aJpxELz3huqFW3gunoiQPhnRQKBgQDH
8a4Ca+9z9ksp/hyLQwHhWNaH8Zbx3XaXFwqtztc9hZCByhwcflBUW61AsoEW9xsR
oFwVZ/NLf1KIC9ttusLZc26LwUEEDR0VY/iDuF8W6bGMfx0LoM3dOBEXO4a/RJLg
8GcSXbs8fJgFYT8ymEhAw4KgkpyksYVB1WygkXlizwKBgFDrr06vRdDcrDtxkHNP
lM+8nZ2c0nyBveqmMbEvEZnrcl+XJFr9G/N/H94T9zfB2bYiStzr2eWJ4Pwc58uZ
J4S/4zESf5L037K+KIq/vft1CgROFBP3T4orRAxNFObqsoEQXm7/rrFZutnZYT/C
R9nDDz/N10sjcgl0UT29NGtS
-----END PRIVATE KEY-----
)SAMLFIXTURE";

inline constexpr char IDP_METADATA[] = R"SAMLFIXTURE(<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.example.org/idp"><md:Extensions><x:Ignored xmlns:x="urn:example">content that the process ignores</x:Ignored></md:Extensions><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>MIIDDzCCAfegAwIBAgIUaTYe4u88HYdxHAABUrUycl9h98AwDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLZml4dHVyZS1pZHAwIBcNMjYxMjE1MTkzMjQyWhgPMjEyNjExMjExOTMyNDJaMBYxFDASBgNVBAMMC2ZpeHR1cmUtaWRwMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA9mn6ptG2QIgZgFYRH35ZPxHsMXlMwReOhvnG0NFLC0R+1K9gPR5mm774wtbrbeOp0vrVPNYd+VZzhYqpLKFYfqF/4Gjp78fpxj79GDvyJdP8H14U3NtL3swF8ZMnYLO0wNnlDgllm7RoiwIWhYNDPvUP4kJfw581nbStenRkA1R/NuQZ9j0hHFV9aowLdZQb0wNLWVNwDnp5EWLBF0/W+RiP5rKMOg6zUBvH3Zx2CPHZkemU7rmPlJVRb2bJ1TEItDklc9C+QHT1NtNurwoAlXnUVf2aaaqvHQ/ge7y29Cha1aLzRB5PEoLqALQZP9oSg+zuL9UXva54YuKhyw49cwIDAQABo1MwUTAdBgNVHQ4EFgQUy+Ny31YYDPIzBqZvSF7YlmeS0fswHwYDVR0jBBgwFoAUy+Ny31YYDPIzBqZvSF7YlmeS0fswDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEA2CYs4c5J9Yu1AQ+MAnMbTvI9XgJmvUHTgTUtNFEBFZLsuifXP0xGPD9NJYHlPlIcGNxYm3onLBmvWfj6EUk4eonV/E5j02fR10caUd0qihHt6331JaWaDxIJcwsfUYN4h9JFkKMdc9f0za0zRcy895ktX4pEG0y/zqF8VD5KIhz4QDwKs8FLFeIqEWmpiCCkxqbUaJKNyyYBJlHD/ImNi7jEbVVv9HWQgg/OwU+MyVsU7H4pZxBL9/Fp5v3cznYAbYkhtHYccfVBW2IK8IJDImqqKT/0FnS4DWizParPEGHt0SUn1cYtIKe1x527HFM7q8G9wCd/SHDxXsfYqm+TvA==</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.org/slo" ResponseLocation="https://idp.example.org/slo-response"/><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.org/sso"/></md:IDPSSODescriptor><md:Organization><md:OrganizationName xml:lang="en">Example</md:OrganizationName></md:Organization></md:EntityDescriptor>
)SAMLFIXTURE";

inline constexpr char IDP_ENTITY_ID[] = R"SAMLFIXTURE(https://idp.example.org/idp)SAMLFIXTURE";
