// The signed SAML messages and the local process files of the C++ tests.
// They are made by test/saml.py and the test helpers. Do not edit them by hand.
#pragma once

inline constexpr char SIGNED_RESPONSE[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_r1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>mtdu7seoybJ8kdn5H7IeUsZ28obZsXkU3qug3TyQIL4=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>Ir6TOXnE2+G/uAOU8Mhb6c7l8IN7ULj/QRTIMgK4DMW53DB9eDpyjz4xLH8JUJVR
6bHxeUvTI10W7sZG0NZKA8X+y1YXqeiMZiKp0n4oitIdgbmsHK/I/FYTTb4p9dnK
VKFp7IH0aLADKF7scEFrJS5ejSrxjYL78T2hxel4W4RQ+z9c6KDkkthtqrdcUBe8
fyh9kZ9DFEV/y4gUNip0f5daKR0v8U0aDwBUlV3GmjbsFW7BAO4TdrYpzy447mC0
G3rceJysgzngJWUZtgEKPdJ8jZgXCTCyoZP8v2FmvBAxNfdmyEN5410qCVoBumGn
nXLmN4R7GXw9kgIjJApVow==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>user@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_ASSERTION[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_a1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>ztvqtrBQO8q720uDklqHeMve9eWu0Eas7cqMOVedCLE=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>YfLzWYTEiHR15yjhUbrEPy6+ztWfu8/DemxzjK0RJSsMBwasIBuUvheujItoVrC2
GIqq+zl4kaRyT+5l8G9bOWb4Ku4XCHXhwRErYHPXorOkjnirvH04I0XEhmeNWP8z
g+pl4Rh3Nfesj2GWa4rjX8zDYJxhOp5Ev81X5iRpHpRf/CTsNMTADWrk3DUThvis
f3zuXkhx4tbdHJtIl5IjZ2V4bvA2lqqYaNZ6CH5qszYkUj+QhLhcpdQIt6ykrCHd
RmXl4uzmyGH43Dc4+VgMIDk4NX35N8UObU589kXlh5Agmb8WMOTzpn/U6NekesGY
AV4a0jjZHVZviTsdH3/NgQ==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>user@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char CERTIFICATE[] = R"SAMLFIXTURE(MIIDDzCCAfegAwIBAgIUWuMviFnkzQtF5UPadwipNv8+O1MwDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLZml4dHVyZS1pZHAwIBcNMjYxMjE1MTkyMTU5WhgPMjEyNjExMjExOTIxNTlaMBYxFDASBgNVBAMMC2ZpeHR1cmUtaWRwMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAqSFc5Bt1iMFRXduYXZGrAzpKr+npBpDMlDMFYFjSreibiyK2jPf3QUSvbdALPQnHHPtW3yzzHPduvKRBWDVoLrdjt1eYYnv4ZgUtJRfrgZ0ojg1wlEnCTdado+pY/ajgNPqf4kvbuPrs+Hd3zOW3nPGCgq7l+j/RtXpqh7dyjiOIwAlcQrzEcrMX5pnvuzY7zvoNj33V3w6iHsAQaG243W6syc1wIii2Mfrx1qpK0qTfxj/FO/1X4wDqRow3Qv3PZTRMWBeISlolO2/B6coq2Y34InhFGW/dmOciLsh9cGcoZ+TdzQ3PsjuY3okKtKrXa+y0GpsVbPmSYtIX/s4OkwIDAQABo1MwUTAdBgNVHQ4EFgQUcLBYS8tQQZKgw7pqnLVhJzOJougwHwYDVR0jBBgwFoAUcLBYS8tQQZKgw7pqnLVhJzOJougwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEATXsVOgHakAdDQNCbPLTZ6JWPBMRfaLTkJ1B3CqCICEhcdClI025oxiyTnQY7p++xIWG7uZpClRERgOR5pSU3UiXVnJts0r8aMm7SCkvSSiHnKH1yH+s8KqoI6U8O477XzFVVxgvOnEttXyp+Ojh0NKMmsoY4LBqjHSDxUEt9pnXr+rTdAmcCN8V3JToCIIOXnLLxdI72FVA8kCSsUo3qyPBVwZyIsYZ1tq1hQweriQMQr9TgmrWUBQU9Jrs+qr3q2FJ/iXAtxabsmFYP2yZJExeHOtErc/8S07jSUVMqQTpXluNmys0yabFmq6yPuUiB5COU7aKyI463Swu3SQd7yA==)SAMLFIXTURE";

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
        "der_base64": "MIIDDzCCAfegAwIBAgIUWuMviFnkzQtF5UPadwipNv8+O1MwDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLZml4dHVyZS1pZHAwIBcNMjYxMjE1MTkyMTU5WhgPMjEyNjExMjExOTIxNTlaMBYxFDASBgNVBAMMC2ZpeHR1cmUtaWRwMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAqSFc5Bt1iMFRXduYXZGrAzpKr+npBpDMlDMFYFjSreibiyK2jPf3QUSvbdALPQnHHPtW3yzzHPduvKRBWDVoLrdjt1eYYnv4ZgUtJRfrgZ0ojg1wlEnCTdado+pY/ajgNPqf4kvbuPrs+Hd3zOW3nPGCgq7l+j/RtXpqh7dyjiOIwAlcQrzEcrMX5pnvuzY7zvoNj33V3w6iHsAQaG243W6syc1wIii2Mfrx1qpK0qTfxj/FO/1X4wDqRow3Qv3PZTRMWBeISlolO2/B6coq2Y34InhFGW/dmOciLsh9cGcoZ+TdzQ3PsjuY3okKtKrXa+y0GpsVbPmSYtIX/s4OkwIDAQABo1MwUTAdBgNVHQ4EFgQUcLBYS8tQQZKgw7pqnLVhJzOJougwHwYDVR0jBBgwFoAUcLBYS8tQQZKgw7pqnLVhJzOJougwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEATXsVOgHakAdDQNCbPLTZ6JWPBMRfaLTkJ1B3CqCICEhcdClI025oxiyTnQY7p++xIWG7uZpClRERgOR5pSU3UiXVnJts0r8aMm7SCkvSSiHnKH1yH+s8KqoI6U8O477XzFVVxgvOnEttXyp+Ojh0NKMmsoY4LBqjHSDxUEt9pnXr+rTdAmcCN8V3JToCIIOXnLLxdI72FVA8kCSsUo3qyPBVwZyIsYZ1tq1hQweriQMQr9TgmrWUBQU9Jrs+qr3q2FJ/iXAtxabsmFYP2yZJExeHOtErc/8S07jSUVMqQTpXluNmys0yabFmq6yPuUiB5COU7aKyI463Swu3SQd7yA=="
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
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCpIVzkG3WIwVFd
25hdkasDOkqv6ekGkMyUMwVgWNKt6JuLIraM9/dBRK9t0As9Cccc+1bfLPMc9268
pEFYNWgut2O3V5hie/hmBS0lF+uBnSiODXCUScJN1p2j6lj9qOA0+p/iS9u4+uz4
d3fM5bec8YKCruX6P9G1emqHt3KOI4jACVxCvMRysxfmme+7NjvO+g2PfdXfDqIe
wBBobbjdbqzJzXAiKLYx+vHWqkrSpN/GP8U7/VfjAOpGjDdC/c9lNExYF4hKWiU7
b8HpyirZjfgieEUZb92Y5yIuyH1wZyhn5N3NDc+yO5jeiQq0qtdr7LQamxVs+ZJi
0hf+zg6TAgMBAAECggEACnoKQrMUv8jsh7o09lmHVLwv/jT+KK2gOUSZKP5iO+r0
dP+h0UUBqFBfPEKD6l8IWi+TkmA6xb4/ZNNunM6KH+1fnEQtKK9HPtfuk6VSAwW/
il/OFnwkhiUs6gd38Gvyn4ra4UNpCUy55dZOByo/tSrHYTMBBKnJYsrXfdq2ROmt
eWVPoaF12K4WNASAwZIutn3x5PLtc1HY+1OsmuOEvznz4gAwDLrRiealNiSiXCFj
A08GVeXKYWva/6stoiy7YmqOcTnGMGSaApg3xsGnpYbJ5LNefN4kA6N3FD1Sh3me
BGOGZI61JxmbjfugMT/ClHjqgRClVDXdR6d6tKom2QKBgQDTxNUrLN5n6X/sSsjg
vUzCQtkUW/aYPjETJvPxQdYOY4Bi+0y34kZBcltGht3viiXLwz1VZIWnVxJ4fnJ4
+UbP7TUTXAhzWl4wD4UvDKNIaUbFSBprklEeoZ0mpOojywbSZ3970GhqLe7mAT4T
0Z39Z8rpGRW5F9/kEVrxbm87dwKBgQDMdKt00JpE8WDPyaMlBBMePKdOvMx5yt1/
Vtl5OiIP6bDh82i7o5GY1g+tMiDISR84CbEB9IJJfoblQJiJYUFF2ssvv+hbs1WU
6NlLBRVUH4jhSVBCUUp0G38zky0QFup9Lpr52YQDrosg0uBs0NmdvN1aoqYwlAra
If81xfAUxQKBgDfD+4aVGDQw7vjgcKmN7+qwA84ysWtB5VZvyYlcluvPE/38wyUh
NvMBFDwsQ8FSlcVksoAMKo34heqpEaf9rMIQawugDrGhuG/bhmzvXQgygOpupFZz
f10bnfCROP8X9cHuc0m9heGAGwsChMBfUMVsUai0bF4DhXffgh1VwYDdAoGAeL96
tz2vroHjzDPonybd56Coqs7D8DYIRHlVbMwRa9Z3OaqYsyCyD1J05bPSOpc80cqf
eGkgPSl1n5VbwN7oPsot7+Bl6Spro8s08aJp60nIfEzhEpmR4CqRIDOOjI8MI6xP
qLl2xvnhfxwroPhjXU46aJngjpYQJq2nXOmulYUCgYAX/rh6MQ65j73kTWLyWHxA
VdW87LakinKs/HW74AKvL7ebAdZ53IE/U0kFbQVXmj1RyB0OrFSC9ZWYAO3wLoV9
LH3htvcJXTcBCVoXsFa0Lju9GxSXwquMWP9y0UV29dEs1UwRRBZN/lcD44jJe/CZ
kwqsQHcRYwXM8M+pJeMBuQ==
-----END PRIVATE KEY-----
)SAMLFIXTURE";

inline constexpr char IDP_METADATA[] = R"SAMLFIXTURE(<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.example.org/idp"><md:Extensions><x:Ignored xmlns:x="urn:example">content that the process ignores</x:Ignored></md:Extensions><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>MIIDDzCCAfegAwIBAgIUWuMviFnkzQtF5UPadwipNv8+O1MwDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLZml4dHVyZS1pZHAwIBcNMjYxMjE1MTkyMTU5WhgPMjEyNjExMjExOTIxNTlaMBYxFDASBgNVBAMMC2ZpeHR1cmUtaWRwMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAqSFc5Bt1iMFRXduYXZGrAzpKr+npBpDMlDMFYFjSreibiyK2jPf3QUSvbdALPQnHHPtW3yzzHPduvKRBWDVoLrdjt1eYYnv4ZgUtJRfrgZ0ojg1wlEnCTdado+pY/ajgNPqf4kvbuPrs+Hd3zOW3nPGCgq7l+j/RtXpqh7dyjiOIwAlcQrzEcrMX5pnvuzY7zvoNj33V3w6iHsAQaG243W6syc1wIii2Mfrx1qpK0qTfxj/FO/1X4wDqRow3Qv3PZTRMWBeISlolO2/B6coq2Y34InhFGW/dmOciLsh9cGcoZ+TdzQ3PsjuY3okKtKrXa+y0GpsVbPmSYtIX/s4OkwIDAQABo1MwUTAdBgNVHQ4EFgQUcLBYS8tQQZKgw7pqnLVhJzOJougwHwYDVR0jBBgwFoAUcLBYS8tQQZKgw7pqnLVhJzOJougwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEATXsVOgHakAdDQNCbPLTZ6JWPBMRfaLTkJ1B3CqCICEhcdClI025oxiyTnQY7p++xIWG7uZpClRERgOR5pSU3UiXVnJts0r8aMm7SCkvSSiHnKH1yH+s8KqoI6U8O477XzFVVxgvOnEttXyp+Ojh0NKMmsoY4LBqjHSDxUEt9pnXr+rTdAmcCN8V3JToCIIOXnLLxdI72FVA8kCSsUo3qyPBVwZyIsYZ1tq1hQweriQMQr9TgmrWUBQU9Jrs+qr3q2FJ/iXAtxabsmFYP2yZJExeHOtErc/8S07jSUVMqQTpXluNmys0yabFmq6yPuUiB5COU7aKyI463Swu3SQd7yA==</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.org/slo" ResponseLocation="https://idp.example.org/slo-response"/><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.org/sso"/></md:IDPSSODescriptor><md:Organization><md:OrganizationName xml:lang="en">Example</md:OrganizationName></md:Organization></md:EntityDescriptor>
)SAMLFIXTURE";

inline constexpr char IDP_ENTITY_ID[] = R"SAMLFIXTURE(https://idp.example.org/idp)SAMLFIXTURE";
