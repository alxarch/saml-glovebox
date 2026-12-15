// The signed SAML messages and the local process files of the C++ tests.
// They are made by test/saml.py and the test helpers. Do not edit them by hand.
#pragma once

inline constexpr char SIGNED_RESPONSE[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_r1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>mtdu7seoybJ8kdn5H7IeUsZ28obZsXkU3qug3TyQIL4=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>AFXJXddcrll/Dze4oePdFiFfrZ8PEEtnTVkv7FVwIV4lbDSnth/jCYtAwVxs1wPW
EnXe5JwTXhd3P3KYWRnbwb9swC8jN+Gxp5+2HHmAHuOREGsj9r//BozCft+qP9dV
ekVlDbsDYju4evjj0nbRtwCPm3aHW/hAdO0xHiPUOCFHWCRkuVvGY1JwRwVgEyr0
MqqsY6v8qXhUWleu0kNYU2BojXa9N9+6ItY8QrJsQw12caup469Zcji+fopJ+ifr
f/+IrUh15oHWNjBso3RntMtzov+8KSLxiSW5A5dlJV4GAQZO8dBwYg+99sgOPQsj
XHQvK71suFAEXhEesc6eEA==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>user@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_ASSERTION[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_a1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>ztvqtrBQO8q720uDklqHeMve9eWu0Eas7cqMOVedCLE=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>0GreCfl+nZqvVUhlgGN5ij9mxaH2jGETCeXwpWZdRbzxH32d8uGebUkAOZu45Hq5
iSkmTro7E3b8ZEr69Ud4Qiy5WxZWJ+NmAXQW7yaLq0PQJutcCKLd+PbmFIL65/NO
FZpDcJiyiYJQ5rPIaVMUOw7KvGQKySkrLrm9H3itphr/+OQAy7yuSe+jt595q8Cq
N29A4Oob1ECIWia1uqU+jrhKYS6ADPKDaqWBzoAQ34s57AtI1KEjfRLd9RXya0zr
tTnLKDmJ2QMlumg3hji707/NMKHVtu/tbQ0eshnYfFquevTGocPAwuqupgvs2dFL
k7bHkEmuZwub2wSTcbfvuA==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>user@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_RESPONSE_OTHER_ASSERTION[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_r1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>16TzRwc2uwewG/VdAKMAGumMBJJFOtThg8xQsBpGWBY=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>U4BjxCLVpSCgXUiFZotZpafLRiFIpcCen45q4WCFesUGLidLjde1M/BuDfJ6MYWp
nSyNwl0OBccFLLCKxhMANDTN2itd9odlUGxwh1qBq8HkxVG6oTIgloNX8sX849Vk
w1rJv8jkweU/kUG6PfsT62YYziH2Ef1y6nUGd921t6VQ5tWuXEl9SKFOoN//wXRt
g1lntAQvRY9zmQUuXAtNWn8VCglG1yMr7ep4/W7y6Epj9wuW6c35c9C6HXOCKg0l
OK55YOkXFJPBgT3cuz5VS4T3wqmgDuDbHi8X8eU0U0sKpIqfRCGDp4PfhsEeOjKb
D0gmdiO8OkWz1XrZACxluQ==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://other.example.org/idp</saml:Issuer><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>user@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_RESPONSE_ISSUER_FORMAT[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer Format="urn:oasis:names:tc:SAML:2.0:nameid-format:entity">https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_r1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>JjQpoN31uzvRX2lhFQVyBo5f8i58qBP6XGaJP4Rygdk=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>cL6OhHi3s1RVhvZFUdJskB5KHP1L08YVZLdOHp5hL4Bap7z+FjtH4bK0IwaKaJ/a
fqHpSA32GX6wY8qODPJ2DAsAFn46iR3PpuUEA2SHeVMSgMR9tT9xdq/QZlV5CT5k
BSAWi4bvxvLB5zFpoiCbLGa8B10yPRxmDD6IUIvg/8mzo/BZOUvtM5NdisqVrF8Q
0dKk5cWaD0Q8qeJzPM2aaySlnfqVlPnbt31dboF05e9MDHvAY/ImixdaEIH/e3B2
yUumUsFKSA/fE5uVJE7L0SQoAGvE/TtGZguPUBz758FqExZAj6fI7w+VaNAzpwwK
e39xHtaXsKFGdK+7140Tyg==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:Response>
)SAMLFIXTURE";

inline constexpr char CERTIFICATE[] = R"SAMLFIXTURE(MIIDDzCCAfegAwIBAgIUF8PcEwp9VY1ovin+ma3iBfl70OgwDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLZml4dHVyZS1pZHAwIBcNMjYxMjE1MTkzMDIyWhgPMjEyNjExMjExOTMwMjJaMBYxFDASBgNVBAMMC2ZpeHR1cmUtaWRwMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA00ABp1hOOKjm27fOt+7LvHHnU2rlPkaJFd6PCJ1U6aLIowgayUhIeA8WFhdw3WaAMIkGXceNJJO1D/sitpec9JP/fnzGiRXQNzP0Fr7swKDimsnMjAE4N3N33rMxS2nLWobApe4Q1ZSV7DVf5lVl1pbB9IaiNH74SqJV5cMhpDZSOvXyzbdagukpKof1f4EIxt4LiSZRCf3VVGhIGW80EilwPDs3AgG9wuaP8jhTx3ypC5xU4ZI9ISwIBsPgobuaGKs59ORHbMtxVnh2K8zmzKmyq1pFTNZfWuQbbcraYj5qnOkAtCOwdOGbI1PjKUHtVW1+CxIgoJNhOiTFu+GeewIDAQABo1MwUTAdBgNVHQ4EFgQU0pOgvjHBTTbKzB1dzD6NDIWLehowHwYDVR0jBBgwFoAU0pOgvjHBTTbKzB1dzD6NDIWLehowDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAeojGLfF5e6/MgW3t3eaoQy/2YfHYi0fg7gaje7fx8gg1Ct4yLJiCYxEG3sqIf9Eh+3VOzVqNXZr44dRJ18OAfqB9moPHZ+o/bNmj7Sq3XhY8aid4Ws0CCi3vmaNaOTHX9j5d3TJw+fj3Qv99X+cxBuca1MEn8epKo1tssqQG/ToZX/FLa9/02sFeiQ6uY/ZTiCubTwOxU6xC2eBPXkXTPf/XcWYHcL9yHLE69fnSRMmGi6MoEr6jsheeP/KGjur9Zuy39bdesp4FKGcpCfoObop308c6dHi0ZI1Xvn7Akcx/eLB4UiT/SSv+9O2OAqM93ZFzqb42Wp9W2zVHWhG/8Q==)SAMLFIXTURE";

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
        "der_base64": "MIIDDzCCAfegAwIBAgIUF8PcEwp9VY1ovin+ma3iBfl70OgwDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLZml4dHVyZS1pZHAwIBcNMjYxMjE1MTkzMDIyWhgPMjEyNjExMjExOTMwMjJaMBYxFDASBgNVBAMMC2ZpeHR1cmUtaWRwMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA00ABp1hOOKjm27fOt+7LvHHnU2rlPkaJFd6PCJ1U6aLIowgayUhIeA8WFhdw3WaAMIkGXceNJJO1D/sitpec9JP/fnzGiRXQNzP0Fr7swKDimsnMjAE4N3N33rMxS2nLWobApe4Q1ZSV7DVf5lVl1pbB9IaiNH74SqJV5cMhpDZSOvXyzbdagukpKof1f4EIxt4LiSZRCf3VVGhIGW80EilwPDs3AgG9wuaP8jhTx3ypC5xU4ZI9ISwIBsPgobuaGKs59ORHbMtxVnh2K8zmzKmyq1pFTNZfWuQbbcraYj5qnOkAtCOwdOGbI1PjKUHtVW1+CxIgoJNhOiTFu+GeewIDAQABo1MwUTAdBgNVHQ4EFgQU0pOgvjHBTTbKzB1dzD6NDIWLehowHwYDVR0jBBgwFoAU0pOgvjHBTTbKzB1dzD6NDIWLehowDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAeojGLfF5e6/MgW3t3eaoQy/2YfHYi0fg7gaje7fx8gg1Ct4yLJiCYxEG3sqIf9Eh+3VOzVqNXZr44dRJ18OAfqB9moPHZ+o/bNmj7Sq3XhY8aid4Ws0CCi3vmaNaOTHX9j5d3TJw+fj3Qv99X+cxBuca1MEn8epKo1tssqQG/ToZX/FLa9/02sFeiQ6uY/ZTiCubTwOxU6xC2eBPXkXTPf/XcWYHcL9yHLE69fnSRMmGi6MoEr6jsheeP/KGjur9Zuy39bdesp4FKGcpCfoObop308c6dHi0ZI1Xvn7Akcx/eLB4UiT/SSv+9O2OAqM93ZFzqb42Wp9W2zVHWhG/8Q=="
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
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQDTQAGnWE44qObb
t8637su8cedTauU+RokV3o8InVTposijCBrJSEh4DxYWF3DdZoAwiQZdx40kk7UP
+yK2l5z0k/9+fMaJFdA3M/QWvuzAoOKaycyMATg3c3feszFLactahsCl7hDVlJXs
NV/mVWXWlsH0hqI0fvhKolXlwyGkNlI69fLNt1qC6Skqh/V/gQjG3guJJlEJ/dVU
aEgZbzQSKXA8OzcCAb3C5o/yOFPHfKkLnFThkj0hLAgGw+Chu5oYqzn05Edsy3FW
eHYrzObMqbKrWkVM1l9a5BttytpiPmqc6QC0I7B04ZsjU+MpQe1VbX4LEiCgk2E6
JMW74Z57AgMBAAECggEAGus9QApVeWHd0ndt0kFjLoG4j7LU6yZzgdkTkpjzK4xw
kwR4NAL6fRYLDfNHELy8LrMfSmRLJ4iM74WPIFkEiU6x+s0X7XsH8Sjf0eWFZ2x4
7m7dmk+YzslvfRjfegkiqR1NFOKCZvz2onFmEC9R+VIfqAhfSLTkmyTBhl7i/WN/
zqa6ys/3KTszun0y/G9zQmjKZ7K6QfXmt1j54sPxs1IMC7STSg7HhM/e5OxhBjl+
gsD53NnH194F+OGYnYtwbVACTet04KShOJ2VRRHedvBkfhJEatLej2JXJYYx3Blx
YexZ4RLq61sESyFP6k2bgg/mBD3Jxg7qD2cbI7dugQKBgQD/MwIT1C3XHh+fJfIR
7hUXQTzrxXY2tgfu9aImclTEzrOS9WMoa9NqJxhHNh+jTnYCy+UBuQOm3TBgIX6w
nQaRJPtn8LEfwi9u/5050tqiLgmcrDMgkNp8wIJToxfOlwOa3SzsJUmmrn+GiyyH
l0EntAdvtKTotg+9NRlUbp8s+wKBgQDT6bISs+hzZCSB3kJu33MDdteblT4PQtXP
PSu7wVaiw9f6VaA6+amgX+kVxzNF/yNuiYG7ddEm9HRLyYK3VoG7B+phzEXpU+H9
/9BpwyoqUFaf7/8ekerUXdUUtoNjG+hu+NYwRul8+yq2yuDgcYI3SrIPqWN2+hS1
gi+qIVmcgQKBgCcCgxTI4GD7x9WqFUDMZgjx/gAEZTejx76taaX64B5dgnG6dPfe
06hsZXetPFTYT43J4S3MPFSrhxOKyzTwK+rP/mY7ErhKFLog9MW8B5O2+d0rLX2S
5vMe8k0apy77Qp/Po2hNot6J2hCVAa+QXXNWP7TBplu0SN+hWEfhyQ81AoGAIsUI
W7s7G5vFxa0zF0AAfgQE0llFanmb3Tn7L/5D+cbKbB+af7KxG0hBVTpu9kArjxpu
t9RX8d1QK5MvqGdAN/DPiyZaHjOOM//CMWg9Rd4SqIFXSavFbPzMVm6v1hYhJ/wa
IKex7bjERGO7S/gz1mCiIKG5WS8lMLbgnTiFnIECgYA/kvg7oewx6Zv7g/Pz7uQK
LzzEM7ZF5OTDytnX9EbgqiRmkTAwlt5dj+36Qw0UgKp7qorHta478j5pCQGrobk/
jz/Qlwc28I5290haJBGRTvRpGDBKD9YRNmCsUSOIr7nxU73+la9k7woYURPyjUq7
6QwKiqZMhz9jn9CgtgMV5A==
-----END PRIVATE KEY-----
)SAMLFIXTURE";

inline constexpr char IDP_METADATA[] = R"SAMLFIXTURE(<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.example.org/idp"><md:Extensions><x:Ignored xmlns:x="urn:example">content that the process ignores</x:Ignored></md:Extensions><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>MIIDDzCCAfegAwIBAgIUF8PcEwp9VY1ovin+ma3iBfl70OgwDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLZml4dHVyZS1pZHAwIBcNMjYxMjE1MTkzMDIyWhgPMjEyNjExMjExOTMwMjJaMBYxFDASBgNVBAMMC2ZpeHR1cmUtaWRwMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA00ABp1hOOKjm27fOt+7LvHHnU2rlPkaJFd6PCJ1U6aLIowgayUhIeA8WFhdw3WaAMIkGXceNJJO1D/sitpec9JP/fnzGiRXQNzP0Fr7swKDimsnMjAE4N3N33rMxS2nLWobApe4Q1ZSV7DVf5lVl1pbB9IaiNH74SqJV5cMhpDZSOvXyzbdagukpKof1f4EIxt4LiSZRCf3VVGhIGW80EilwPDs3AgG9wuaP8jhTx3ypC5xU4ZI9ISwIBsPgobuaGKs59ORHbMtxVnh2K8zmzKmyq1pFTNZfWuQbbcraYj5qnOkAtCOwdOGbI1PjKUHtVW1+CxIgoJNhOiTFu+GeewIDAQABo1MwUTAdBgNVHQ4EFgQU0pOgvjHBTTbKzB1dzD6NDIWLehowHwYDVR0jBBgwFoAU0pOgvjHBTTbKzB1dzD6NDIWLehowDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAeojGLfF5e6/MgW3t3eaoQy/2YfHYi0fg7gaje7fx8gg1Ct4yLJiCYxEG3sqIf9Eh+3VOzVqNXZr44dRJ18OAfqB9moPHZ+o/bNmj7Sq3XhY8aid4Ws0CCi3vmaNaOTHX9j5d3TJw+fj3Qv99X+cxBuca1MEn8epKo1tssqQG/ToZX/FLa9/02sFeiQ6uY/ZTiCubTwOxU6xC2eBPXkXTPf/XcWYHcL9yHLE69fnSRMmGi6MoEr6jsheeP/KGjur9Zuy39bdesp4FKGcpCfoObop308c6dHi0ZI1Xvn7Akcx/eLB4UiT/SSv+9O2OAqM93ZFzqb42Wp9W2zVHWhG/8Q==</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.org/slo" ResponseLocation="https://idp.example.org/slo-response"/><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.org/sso"/></md:IDPSSODescriptor><md:Organization><md:OrganizationName xml:lang="en">Example</md:OrganizationName></md:Organization></md:EntityDescriptor>
)SAMLFIXTURE";

inline constexpr char IDP_ENTITY_ID[] = R"SAMLFIXTURE(https://idp.example.org/idp)SAMLFIXTURE";
