// The signed SAML messages and the local process files of the C++ tests.
// They are made by test/saml.py and the test helpers. Do not edit them by hand.
#pragma once

inline constexpr char SIGNED_RESPONSE[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_r1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>mtdu7seoybJ8kdn5H7IeUsZ28obZsXkU3qug3TyQIL4=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>VhqoSNhTkTTK8n6n5RtSUoig7H+hHonstiBpjdGzZAWDcK2HR6ALvPeqXzFaGDJ+
LiyQEE+lvfzvyYdt41EcRpwmbLVO+br4QiW06gJ/cIMD4rMN4ME5zZMdjEMkVp6T
IhISfsXdFMC6ezQjtLjnS3A0tj+JOrxVTkn0ut/9Q4SpYvZtNYX29xQCskTVIKeD
fZezjKsENSN/2X7xGpKs2AQGvSxNN26R/XDvz62c9pGLuAXw956sN76rgMTsAoqu
lyMclenFn2kYcBMcGqvByUYF3SOu0OED0D5owkyP+VxDV3+Yfqu0V1HNVzkAbfB0
Mf8ejhR/a5yUx+O8Bfvv6Q==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>user@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_ASSERTION[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_a1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>ztvqtrBQO8q720uDklqHeMve9eWu0Eas7cqMOVedCLE=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>T6Teb3XGBE1FlswUyo2zfRvgsZ7KO6ah2WOIhf9xucg+JRlRV8/NJDYEpAzeZKuV
tVckM4Sk5vdKVsNnt9hsGtj34hmyqqEssCaUZpEchTOyA7KOBXq/kbTYRm2qtmHe
py4xZbTIzy9BbgZcSxtV6RGPs6ROCYVfrFIc5ZI6f2d5MGskVS28tWN9JckVldix
e8+18RjHL4WVseUfrTK4eIexU78a6Ig23CON4VpTDKTqqZDO+BibE/k3QsFJIzXC
IvWU2gOUAg4erUSdMFPZZoBjvvGZ1EhjoHaqf/n0V3iV4UquQ07H3lxyyO5zjUL2
vFEpeyIf0GH33yW8aOvfBQ==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>user@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_RESPONSE_OTHER_ASSERTION[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_r1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>16TzRwc2uwewG/VdAKMAGumMBJJFOtThg8xQsBpGWBY=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>kzJT6A4/OzMHVdTs3l3DrorLDh4cjcBtCllE5JwcuOOb9g4P4w81IOgfRmdRz3mL
Vlq7gCtBSlwLYYEIfIQ414ZuiVfljickpKKeTlab9akXthwsS8mwRyXdr78ay7tR
hZZNwT/PWOU6VEhBad5BGwIoLfjdYDb7V+OnLEtLKlQD8snC2ZdcmIxjf7V4cxD/
wbbcsdOhLXo7lJ9UQ8nON/fN844Y+2kX6/JCXyxORSO9dEWzZGnCclpqJ0bFb7mC
S3aGLsGiV7acQEp1Z0Hld5jKBmGiAbFXvivq51f2uPjS1HTRD6pP/ZC8wNzlEp9x
nT2TbF50dSgOJQ0cGWtGng==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://other.example.org/idp</saml:Issuer><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>user@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_RESPONSE_ISSUER_FORMAT[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer Format="urn:oasis:names:tc:SAML:2.0:nameid-format:entity">https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_r1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>JjQpoN31uzvRX2lhFQVyBo5f8i58qBP6XGaJP4Rygdk=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>tO7rVQAhpZoxLpS/bHIZ+2ezdFMPKbdVQziyzyI3REux2AJN4tjnDh/4VAvYX55D
2los1rBqxUwMPdzQl+tTsXaqRzjG9MDMSq/CRV0WtrPZmd2Mlty9nt4kebqyneFd
x5frRuUTEqbSmFGehRQ0UMOcTVxtId4l4SYtGHd6QgKWP5G0BbFqK0OnAJ1TH0lD
szT17MFQpqeftoxBN8rAWuCsbJl+Tz4D8Pe9N3m66vg3HbMNXUrRNQ5WjZ/6IB34
30fgO6xrNBIfv+a9BS3+KkTGfkwcnlPDifEgjtrcS3d79+kxj3FTQgzqXX64Qo2l
PEhKH7t3DftuXdj1uq+tyg==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_ASSERTION_ADVICE[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_a1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>Q47EEhURtdZ0xTcTGL2z/ygUe0hVklCWCj+5Vpt6hWc=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>uCrbyFe+WBtmH6qjCWFRJh6JoiVQCeA9PmTfKbpbI3PSrfRypU/g+IjCouCJngUj
MWAUhnlUp4y3BYMTYNJyUAQxJypfCB9jNOtZ2Yi3R73Cgy+hva+9hbC6J/wSt2mp
+t8wTy9MG1zJXg1zKQcKvExPf54cpo8tQ5o8gT7p4MM/vVRRgdSwofFiAg7HWfEY
l2+Yr9NaIkrgUOG3es3tS4G9QDUYIfKcF78g1I/ZYVlqkjotBsJigieD4XiBHmoY
sRKs0sTBPxEzFmlYOic0rPDYWlFhLnOJc41GcURU5hpUCoN8X+rLy5yE73tSUEZ6
Judz1AwRBfihAiSXzUJxpQ==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><saml:Advice><saml:Assertion ID="_advice" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>advice@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></saml:Advice><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>user@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_ASSERTION_BAD_ADVICE[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_a1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>Xnomog5t0WrsYleDFHsWrX/8cprCDdL7BcvK1j/2OsI=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>d9qmll9UH2yIv7VBhRMybN3Ey3jLt6BZcnJC++SML7mHLTFtpwTrc7Xbh3bzWt9H
AFU30dnd3jpv6U061mNm1BcXohmDoaKVTztVjAA3zRIMNH1s4IbHB/STPqv7QNjs
azjHDqXC93xA+MhV64mmOdj6dq48KU7AooXKZ46wsYnX8iF7ZX3SYUHBTVwcAA0j
JxT616Sm7DIELT4r1mN5w8U/k4CbT02jdAQMPVzS733j0JjASjjwlyi8/eNOKn2C
xfJgBEK3INThwNiEnHEjSe8l0IdZFOVnXC7uE0yUPmIcFQiDC8pD2U9+2zWW68pG
K4He8JLKk44KYkVr2RBxEQ==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><saml:Advice><saml:Assertion ID="_advice" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_advice"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>advice@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></saml:Advice><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>user@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_RESPONSE_EVIL_PREFIX[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_r1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>qwVN9DZ2X7MaqJ6l1dpQRq0go1ZnH3UdzAjTGlxib9c=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>KHpVvCm/Jcw+BFfBOS9KyzfoIje9azcpcwCMiqsvXKYvhfjMowL48uxTd7rnaRcG
HAsvGjk4yx16jVhmRoS4B0FIrhRA72Nm8/1vRVGBpHNxi6/se0NU7OiVx6rm4XjY
kD63S97JCEOdn8DxTSi5dyWNfIdQ7OdNEkJYefRowsh71BUMAkw5OqIqgSnu0TiR
PfFtEr8oCFKC3KWo+pE9ovRCvl3DAhHAaMgc+5WNLXJNtotsuSA/IgCLGTYQEE7H
kMMs+s2drFNhbsMaj/bMOG0G8deRH7OzkGkFm1kvU0eojkpvR/Ea0k/tGyTXgtDB
HleDhVobGbhSqlsNwA+dvg==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion xmlns:saml="urn:evil" ID="_e1"><saml:Issuer>x</saml:Issuer>evil</saml:Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_RESPONSE_EVIL_DEFAULT[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_r1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>z2RB6/Ej2kl63Hf/cZeLtNeDAkpy6vo+sk9Wp5LhxHM=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>gQaa9n6J+w9ou9TrSK8IhSbLLe226qxdV3uTfDgDtbTHH2fPDFFHG3zFnPdu8oAy
lHHEzAuQ17axyq4giQb7a1f3Sm2r/tgP5pkxM1tQVMz+ZB4Y9PRufJdU5PCz6SWa
M1v0SvlgCEazEdiAEPvwmcNkVG+h9WlY2+3hZg39FVuovsbDs4X5Ot+OncCUpwSa
qwQYqwQSEOXtL6Ovg8BXBtwXmx8NJHdXOFck+jy+F/mvfg6w0KF8JYpHm+YUUgOE
Ptg79j123csTRyc043ZrjdW2YrRFGvFbg7p+ZaDMHk7L8841yJLBASPSJhQBrERT
tjyAVyp6omRTnyFjQBrhCg==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><Assertion xmlns="urn:evil" ID="_e2">evil</Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_RESPONSE_EVIL_NO_NS[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_r1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>xzx3sXb+XNj7AtQ3Q4qI/woKm6vdSUnSd0hDT0klO/A=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>Fps/PN3p3lrpsGpBIFTx8d2dtamI69aSyJX6xD8hpIooTDqZBT9oNEoepD/2Ovu1
ZwW9UWOKojCqRVC0IzFpQtCwZW0j1fdbOxxa8Z+GojYt3eAMzbNBow4tWf0kX6Jk
4rkFqLltv/Lw3NdE0jlumSHIMshHUGxMuAl6ixKRmXp3oq518PoM/uui/2NG/i3f
mEXt3n3H1NPByDUruCfcsgJkspYAaOTdQI2DH4TPWBoiZtSJ/e9/DCA74R2dTlRX
hsmm/HHrzCpvWhGdIITkusTPqsQFlcU9jDXAB0H5WUkuKpyfoxvQsb0Bn/Q0/Wd/
VNJvbdVfJVgCuBYB7v+EYg==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><Assertion ID="_e3">evil</Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_NESTED[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><samlp:Extensions><Signed ID="_s1"><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_s1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>31ZZcBxvLVd26ob4cVoafqhFCGahBnoaRc+kXVuSzbk=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>kt/QHIwLfUfkgSxPPqDSgjzXzUJzJSaPtMM21YEjJqedcn5mKI7xWhLu0zH/ukgB
NobhR3P2iz5q3Dl0pHRRPrdWo9JQifigg4qFY7A3TV5YQEuXUa+CUzuLVMa42x4b
fPCkWnQQ+dQMz2IlihCjDosjrpf0AloNlKlaB1mOPAek9HQ+rsMHSOxHezfcUaUR
sREQPOJzHTQX/lPA1+ykXzeUF9x9eq7dKhVS3/mdbSBbT6tacAvVfaujTmVbuxbA
CZa67+4vjox9W9HuvHshCt/2K9Wbusq3SpzcveH8L3qadJMHsXzr7zuDlrMEotk6
QY2LtkagKQEt9q5mHSHgwQ==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><Signed ID="_s2"><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_s2"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>G2gZaGKfF4MmC6M0SscZiwAf7N48Ymmhwxar5/VwmVs=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>LypfQtTj5lJNsh1E1p5GNQTS7XHjtTuDwr6YVB0/OJpgC8SRTx2wxcN+jUxNtQ/K
xbKWIdOqIBzYqBM3dDr+0n8k7P+Nn9rS1dkz/dk8OdlpAImmsdsQVWNiTH9Yvtlv
Ok1d8PvaBHTVqT3ua5MCG4zoH4ZEOFiX+iguhWGT9RWCFzMaj24KyLfOKOt5e794
Guqetcv6Trn9N2LNGprYSkQvdf8VBtseND0dDiOfT56z8FCO7TEw8oN7tFS0B9as
+6nnEz1XMP/GLnXPSTVXqsbgVkAxAQXNwG/4oKGqWOkh7KmEs3oJvIMGSSQMV1eB
MvxoWGZu5UvF0/8UcGg4sw==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature></Signed></Signed></samlp:Extensions></samlp:Response>
)SAMLFIXTURE";

inline constexpr char IDP_METADATA_TWO_CERTS[] = R"SAMLFIXTURE(<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.example.org/idp"><md:Extensions><x:Ignored xmlns:x="urn:example">content that the process ignores</x:Ignored></md:Extensions><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>MIIDEzCCAfugAwIBAgIUScXJDhfxGqYeJ8d/smVhDGdAwZAwDQYJKoZIhvcNAQELBQAwGDEWMBQGA1UEAwwNZml4dHVyZS1vdGhlcjAgFw0yNjEyMTUxOTQwMzZaGA8yMTI2MTEyMTE5NDAzNlowGDEWMBQGA1UEAwwNZml4dHVyZS1vdGhlcjCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAJg+Sekla+R/gaAsG5Xgh6Hcv3+A1Ue9fd6bEJuKi6lZiAsPxMiDliCF4IatUjmluQEr1qi97ZwwgJH18nnIsa4D6ffC3PAu39NQXdOxFWCfNxxkoNvEe4Z/dDB+cE2qNifV7Su2OuHaiTTmM8N8147FREusd/1NYy/kpv0Ie02EadCnrM1P69I05/vYHZeTrugOIJzWx91evFE3BWy/U2E3xwsPVoTEUinTholfpSy0TD3O9UggDyFeTwF+P66Jb0Mm1gkMtX+rmQpG+CPIax1sBhe6vEx0m6tfJLKyah6sx3ZOOcOtlP2w/uu4osfD1a67gaMnLprfQ+FAt2PHQK8CAwEAAaNTMFEwHQYDVR0OBBYEFDbdcTZK0SsGXFI5A6XoGej+SGu8MB8GA1UdIwQYMBaAFDbdcTZK0SsGXFI5A6XoGej+SGu8MA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAJdds92+pfqVlSSzE0H8/p9LuWRhr03dERHbwJbchYg6CzUxLAXp11EWUi97XSTV4pvcLkk4GcWbosq+hn9QP1zAJpRyY8ugMP42yS2dAK++aJXeUyaOjDgGbnFFSz2aVSUcqZNdousXozQNgFFyF7eQlXuQGZ9esovdje5iuxCS9nrfG/XlZlf0VAJrk5tBBBFyzeYFoiOEc26ORpVQ2cMjwF+RFcvpzVnqBSmo8hlUqtiudG25qkl1iiy/Q5LH/hJQraIOnTrgHAR/ND/CqPNwldpnWXuDC622JhNsMZHY25Lk2psJNiEjjdRED/SDBXaVxwJkuxeTxuNK3xS8oF8=</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>MIIDDzCCAfegAwIBAgIUZnIuf05S9PzCJXnJp/Tcrc4eHS8wDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLZml4dHVyZS1pZHAwIBcNMjYxMjE1MTk0MDM2WhgPMjEyNjExMjExOTQwMzZaMBYxFDASBgNVBAMMC2ZpeHR1cmUtaWRwMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAx9xMB2TXfRRZ1qObOj59JBQEmmbf15fWpe5voYtCoEH2CdLeA1dLRX7NH+AUCmubTsntcVxQoNKcQGeyv+GJFlZ7RI8ZduDXGX+OkVz12Q043ila1VGLNRq4djtNKxpb7u3lvpAkFcFSJi+8zfm0CuiQohrH5N6xd5gnKZngH/mHexYi4WD99CTYTfkIjbrQVl2SdbEwsl76gwUTIUmJzkTXXaJebDYcRfVzHhIcHqOo7XI7gj/C+in8iFhAdYQU5PFmaURE3f/4pZbPY6K8nCcxi4sOFM2pL/AbBU9CyPD14WR1UjSrTL0Cd9TKKnNg5SgIQsvUif75VgeB/NP6nwIDAQABo1MwUTAdBgNVHQ4EFgQUGzj7htF6XEf6Gq3quXr00jMGV78wHwYDVR0jBBgwFoAUGzj7htF6XEf6Gq3quXr00jMGV78wDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAT3ma6L2i5qm/YH9V5gJbfwtjUtPSHyWmPrDiKl5OJJe16UXs+0iNDyHVQy6Wzb84XYrM+Dd9kJy2jOsZGMMqHMKAFIs5yBEuDvr69tGAdT/+CbAl80H16+Gvou9DpsDTDYPcR9tmNEZIzkVdwUuazxGXMTG+OZVmwx/dr+8t9/GCCKTMmo/eXsgbJBxScTbZM325EaiZSS1fv6RORJ5v3XqGo+QRAx99dgKDVKDgwiFg64CYYzHDbON7sbY5Inwb4yJYSoVwgOGAsc7Gq9xMjaI99qtLNCrhePPiGi7YQ3SkS88iIGi/eTmxb3Dl0ofO8VNnt1gIm31CsRUe8+h4Fg==</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.org/slo" ResponseLocation="https://idp.example.org/slo-response"/><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.org/sso"/></md:IDPSSODescriptor><md:Organization><md:OrganizationName xml:lang="en">Example</md:OrganizationName></md:Organization></md:EntityDescriptor>
)SAMLFIXTURE";

inline constexpr char SIGNED_METADATA[] = R"SAMLFIXTURE(<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_md1" entityID="https://idp.example.org/idp"><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_md1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>1Nv4RthuQJcXdCzP7IYrXB9Uye5bimKWVZd77M6KduQ=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>r7FGKcRsZqR0hHE9OU3s3xsCc4DE415s6J5smu4YzQe6lsvGjYfWWKVCB9INoId5
OdBd0moKoEoSzx6sJZaYQRl9mkhMidxnNyhhOf137YDeGRMVM87zzJH4PHawwxFH
3yrbYAQKZ0UZkryl8PjQgEf3pz8xJtPHeoMuz7zFXjmMeBuM4SOo1eanwTW6Ge3M
Rh1zTt+X6ZnEKzXnC6CXJtXjszkL7wLi0rv3MkXColnYN30EYxm75ajG6RqaSLv/
tjNgFELUNCrMGASlij+A3hqe4pyMlBeuMlQUuX5ZDUsimkwDgbRxtFowF6k3YRcy
rcqLknuy6qUmXYhAIIDVDQ==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><md:Extensions><x:Ignored xmlns:x="urn:example">content that the process ignores</x:Ignored></md:Extensions><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>MIIDDzCCAfegAwIBAgIUZnIuf05S9PzCJXnJp/Tcrc4eHS8wDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLZml4dHVyZS1pZHAwIBcNMjYxMjE1MTk0MDM2WhgPMjEyNjExMjExOTQwMzZaMBYxFDASBgNVBAMMC2ZpeHR1cmUtaWRwMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAx9xMB2TXfRRZ1qObOj59JBQEmmbf15fWpe5voYtCoEH2CdLeA1dLRX7NH+AUCmubTsntcVxQoNKcQGeyv+GJFlZ7RI8ZduDXGX+OkVz12Q043ila1VGLNRq4djtNKxpb7u3lvpAkFcFSJi+8zfm0CuiQohrH5N6xd5gnKZngH/mHexYi4WD99CTYTfkIjbrQVl2SdbEwsl76gwUTIUmJzkTXXaJebDYcRfVzHhIcHqOo7XI7gj/C+in8iFhAdYQU5PFmaURE3f/4pZbPY6K8nCcxi4sOFM2pL/AbBU9CyPD14WR1UjSrTL0Cd9TKKnNg5SgIQsvUif75VgeB/NP6nwIDAQABo1MwUTAdBgNVHQ4EFgQUGzj7htF6XEf6Gq3quXr00jMGV78wHwYDVR0jBBgwFoAUGzj7htF6XEf6Gq3quXr00jMGV78wDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAT3ma6L2i5qm/YH9V5gJbfwtjUtPSHyWmPrDiKl5OJJe16UXs+0iNDyHVQy6Wzb84XYrM+Dd9kJy2jOsZGMMqHMKAFIs5yBEuDvr69tGAdT/+CbAl80H16+Gvou9DpsDTDYPcR9tmNEZIzkVdwUuazxGXMTG+OZVmwx/dr+8t9/GCCKTMmo/eXsgbJBxScTbZM325EaiZSS1fv6RORJ5v3XqGo+QRAx99dgKDVKDgwiFg64CYYzHDbON7sbY5Inwb4yJYSoVwgOGAsc7Gq9xMjaI99qtLNCrhePPiGi7YQ3SkS88iIGi/eTmxb3Dl0ofO8VNnt1gIm31CsRUe8+h4Fg==</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.org/slo" ResponseLocation="https://idp.example.org/slo-response"/><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.org/sso"/></md:IDPSSODescriptor><md:Organization><md:OrganizationName xml:lang="en">Example</md:OrganizationName></md:Organization></md:EntityDescriptor>
)SAMLFIXTURE";

inline constexpr char SIGNED_METADATA_WITHOUT_ID[] = R"SAMLFIXTURE(<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.example.org/idp"><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI=""><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>jiF8b+Xxd6eFJJfYRUi1ZmtZB3cXh1jccmXZPNKQaXE=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>rUFNEuuAeSOwyLnRr0hrzaN2ZPcmYMvKi3166ssNdF8rCQ5Cw3671Khu7dL6DqBS
ISUFmrrBKSzqVh1J/DNiR0R8JnLLUpvfkh/bapO50l+9hAJOAyQzadmNFwuUg5/+
FQoCpSUq2j3xL8ktdD4aldxCrkeqq1Qe9xksFUx4dF5Zj/rnwihnDIOiPJF4uMhg
znsEgCYXXwX7n6cKR8h+JTtwftOvo/TKL+ikNlswhhLZaq3m7obPOK2+c8w/wXdB
eTvQ/75xIx7L0eNzTjINu9KU+1hHO4aeszQ9WAY+pFGmaOl4G6kytpVNeWCCQggg
tGQ4PnNA1bjhr/sgxJAx5A==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><md:Extensions><x:Ignored xmlns:x="urn:example">content that the process ignores</x:Ignored></md:Extensions><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>MIIDDzCCAfegAwIBAgIUZnIuf05S9PzCJXnJp/Tcrc4eHS8wDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLZml4dHVyZS1pZHAwIBcNMjYxMjE1MTk0MDM2WhgPMjEyNjExMjExOTQwMzZaMBYxFDASBgNVBAMMC2ZpeHR1cmUtaWRwMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAx9xMB2TXfRRZ1qObOj59JBQEmmbf15fWpe5voYtCoEH2CdLeA1dLRX7NH+AUCmubTsntcVxQoNKcQGeyv+GJFlZ7RI8ZduDXGX+OkVz12Q043ila1VGLNRq4djtNKxpb7u3lvpAkFcFSJi+8zfm0CuiQohrH5N6xd5gnKZngH/mHexYi4WD99CTYTfkIjbrQVl2SdbEwsl76gwUTIUmJzkTXXaJebDYcRfVzHhIcHqOo7XI7gj/C+in8iFhAdYQU5PFmaURE3f/4pZbPY6K8nCcxi4sOFM2pL/AbBU9CyPD14WR1UjSrTL0Cd9TKKnNg5SgIQsvUif75VgeB/NP6nwIDAQABo1MwUTAdBgNVHQ4EFgQUGzj7htF6XEf6Gq3quXr00jMGV78wHwYDVR0jBBgwFoAUGzj7htF6XEf6Gq3quXr00jMGV78wDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAT3ma6L2i5qm/YH9V5gJbfwtjUtPSHyWmPrDiKl5OJJe16UXs+0iNDyHVQy6Wzb84XYrM+Dd9kJy2jOsZGMMqHMKAFIs5yBEuDvr69tGAdT/+CbAl80H16+Gvou9DpsDTDYPcR9tmNEZIzkVdwUuazxGXMTG+OZVmwx/dr+8t9/GCCKTMmo/eXsgbJBxScTbZM325EaiZSS1fv6RORJ5v3XqGo+QRAx99dgKDVKDgwiFg64CYYzHDbON7sbY5Inwb4yJYSoVwgOGAsc7Gq9xMjaI99qtLNCrhePPiGi7YQ3SkS88iIGi/eTmxb3Dl0ofO8VNnt1gIm31CsRUe8+h4Fg==</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.org/slo" ResponseLocation="https://idp.example.org/slo-response"/><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.org/sso"/></md:IDPSSODescriptor><md:Organization><md:OrganizationName xml:lang="en">Example</md:OrganizationName></md:Organization></md:EntityDescriptor>
)SAMLFIXTURE";

inline constexpr char SIGNED_METADATA_OTHER_SIGNER[] = R"SAMLFIXTURE(<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_md1" entityID="https://idp.example.org/idp"><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_md1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>1Nv4RthuQJcXdCzP7IYrXB9Uye5bimKWVZd77M6KduQ=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>NnsRIgqeT1xEzkcCti7X23nvBSi/Q4yAbq9Ait75wVzg2eEcxD7RD1K6yffCu8wn
E8TlNVRv+mAp8p4fc1ARB6jzh0PKdzqP6+MHVNuuqTitIB7mxUomv8GhJBKwkLFW
DOjNbJJKSZ/JIYbWAaIZ6o6DNdd+Z+NcUuw24wMD9rO3U41s8I0btWSWRgRqDK+6
kjqJMr0rywea4Arm3UwBKNMTlrQ2BD+FZtG3bMMXo02I8+ULznHGMcwENpK9krAB
qMJUeW5mj+33nmU9DtV8zpfYSQJpsIw5WTme+T0KUytVJffMN3PYq082H8KgRMng
4m7InVN6XCkW3L1IkWG2Yg==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><md:Extensions><x:Ignored xmlns:x="urn:example">content that the process ignores</x:Ignored></md:Extensions><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>MIIDDzCCAfegAwIBAgIUZnIuf05S9PzCJXnJp/Tcrc4eHS8wDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLZml4dHVyZS1pZHAwIBcNMjYxMjE1MTk0MDM2WhgPMjEyNjExMjExOTQwMzZaMBYxFDASBgNVBAMMC2ZpeHR1cmUtaWRwMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAx9xMB2TXfRRZ1qObOj59JBQEmmbf15fWpe5voYtCoEH2CdLeA1dLRX7NH+AUCmubTsntcVxQoNKcQGeyv+GJFlZ7RI8ZduDXGX+OkVz12Q043ila1VGLNRq4djtNKxpb7u3lvpAkFcFSJi+8zfm0CuiQohrH5N6xd5gnKZngH/mHexYi4WD99CTYTfkIjbrQVl2SdbEwsl76gwUTIUmJzkTXXaJebDYcRfVzHhIcHqOo7XI7gj/C+in8iFhAdYQU5PFmaURE3f/4pZbPY6K8nCcxi4sOFM2pL/AbBU9CyPD14WR1UjSrTL0Cd9TKKnNg5SgIQsvUif75VgeB/NP6nwIDAQABo1MwUTAdBgNVHQ4EFgQUGzj7htF6XEf6Gq3quXr00jMGV78wHwYDVR0jBBgwFoAUGzj7htF6XEf6Gq3quXr00jMGV78wDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAT3ma6L2i5qm/YH9V5gJbfwtjUtPSHyWmPrDiKl5OJJe16UXs+0iNDyHVQy6Wzb84XYrM+Dd9kJy2jOsZGMMqHMKAFIs5yBEuDvr69tGAdT/+CbAl80H16+Gvou9DpsDTDYPcR9tmNEZIzkVdwUuazxGXMTG+OZVmwx/dr+8t9/GCCKTMmo/eXsgbJBxScTbZM325EaiZSS1fv6RORJ5v3XqGo+QRAx99dgKDVKDgwiFg64CYYzHDbON7sbY5Inwb4yJYSoVwgOGAsc7Gq9xMjaI99qtLNCrhePPiGi7YQ3SkS88iIGi/eTmxb3Dl0ofO8VNnt1gIm31CsRUe8+h4Fg==</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.org/slo" ResponseLocation="https://idp.example.org/slo-response"/><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.org/sso"/></md:IDPSSODescriptor><md:Organization><md:OrganizationName xml:lang="en">Example</md:OrganizationName></md:Organization></md:EntityDescriptor>
)SAMLFIXTURE";

inline constexpr char FEDERATION_CERTIFICATE[] = R"SAMLFIXTURE(-----BEGIN CERTIFICATE-----
MIIDHTCCAgWgAwIBAgIUViQVEHldGd3Yp+HYn3ItHB6hJzUwDQYJKoZIhvcNAQEL
BQAwHTEbMBkGA1UEAwwSZml4dHVyZS1mZWRlcmF0aW9uMCAXDTI2MTIxNTE5NDAz
NloYDzIxMjYxMTIxMTk0MDM2WjAdMRswGQYDVQQDDBJmaXh0dXJlLWZlZGVyYXRp
b24wggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDIXc/+sCbA+NrvXHwi
DTA146aJq9HW11YwKVKSa4+mwEtXU/b0pndF/j80lYL9N0r2uj91XXzkzu8UxMRE
j8jzbVkw+a0t6Zmhd9usr2/1vdSrkmhZdzUV1KkVUinDpE0SiVFyOXNpbJwJO+G9
KJaizzq/EBA+qWhKrruk63mdvnRlIJMLCEeGMkA77LchXWgAiMgbiJMuDWDQrRhV
gG+xlL8oUron2yohlc+XxoZP6fz1B+ICbkZ6a02uCpolTckw6CZPXX87q2IoQg9X
3jzi7XxeRGZZi6XA7Xk6qoeWFysp4Z0bNe68wrFa1GWlsgv2DvRRIMQD92ZKw715
znOBAgMBAAGjUzBRMB0GA1UdDgQWBBS8qXSn0OCl1xKxeME9o7Mf1S2bzDAfBgNV
HSMEGDAWgBS8qXSn0OCl1xKxeME9o7Mf1S2bzDAPBgNVHRMBAf8EBTADAQH/MA0G
CSqGSIb3DQEBCwUAA4IBAQBARbOUXwpHwyzjxj+XjZg+FGULV94R1G1LGkAO5Jxq
sb7K5r3UnFLYASBUg6G3IgXRDibxEVfRMd+0FXDMAB3XbbvuRUbkv54F1wPGkjEm
TQOlJoEKECB49jOhIS1Rd0KIL3ZqClgSGMzqJdm98psHqvFDIyaz4PI4Gm37UGnU
5ZH1FudJt6gFjmuJKCYChWTpaoNwPwBRP0uyqGLHiYxlIeZVtKfd/FgyuY7sg9HI
jR0Fi+RS1ANLpH1bJo8eKdeOlkOkYzGdWdeNssdO8S2ZhX/dubyZZzhseK3iBlGR
iib1zE6udSPuRO+AEgqOyvLVDI78K8MIIO3g0xMSzT0h
-----END CERTIFICATE-----
)SAMLFIXTURE";

inline constexpr char OTHER_CERTIFICATE_PEM[] = R"SAMLFIXTURE(-----BEGIN CERTIFICATE-----
MIIDEzCCAfugAwIBAgIUScXJDhfxGqYeJ8d/smVhDGdAwZAwDQYJKoZIhvcNAQEL
BQAwGDEWMBQGA1UEAwwNZml4dHVyZS1vdGhlcjAgFw0yNjEyMTUxOTQwMzZaGA8y
MTI2MTEyMTE5NDAzNlowGDEWMBQGA1UEAwwNZml4dHVyZS1vdGhlcjCCASIwDQYJ
KoZIhvcNAQEBBQADggEPADCCAQoCggEBAJg+Sekla+R/gaAsG5Xgh6Hcv3+A1Ue9
fd6bEJuKi6lZiAsPxMiDliCF4IatUjmluQEr1qi97ZwwgJH18nnIsa4D6ffC3PAu
39NQXdOxFWCfNxxkoNvEe4Z/dDB+cE2qNifV7Su2OuHaiTTmM8N8147FREusd/1N
Yy/kpv0Ie02EadCnrM1P69I05/vYHZeTrugOIJzWx91evFE3BWy/U2E3xwsPVoTE
UinTholfpSy0TD3O9UggDyFeTwF+P66Jb0Mm1gkMtX+rmQpG+CPIax1sBhe6vEx0
m6tfJLKyah6sx3ZOOcOtlP2w/uu4osfD1a67gaMnLprfQ+FAt2PHQK8CAwEAAaNT
MFEwHQYDVR0OBBYEFDbdcTZK0SsGXFI5A6XoGej+SGu8MB8GA1UdIwQYMBaAFDbd
cTZK0SsGXFI5A6XoGej+SGu8MA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQEL
BQADggEBAJdds92+pfqVlSSzE0H8/p9LuWRhr03dERHbwJbchYg6CzUxLAXp11EW
Ui97XSTV4pvcLkk4GcWbosq+hn9QP1zAJpRyY8ugMP42yS2dAK++aJXeUyaOjDgG
bnFFSz2aVSUcqZNdousXozQNgFFyF7eQlXuQGZ9esovdje5iuxCS9nrfG/XlZlf0
VAJrk5tBBBFyzeYFoiOEc26ORpVQ2cMjwF+RFcvpzVnqBSmo8hlUqtiudG25qkl1
iiy/Q5LH/hJQraIOnTrgHAR/ND/CqPNwldpnWXuDC622JhNsMZHY25Lk2psJNiEj
jdRED/SDBXaVxwJkuxeTxuNK3xS8oF8=
-----END CERTIFICATE-----
)SAMLFIXTURE";

inline constexpr char CERTIFICATE[] = R"SAMLFIXTURE(MIIDDzCCAfegAwIBAgIUZnIuf05S9PzCJXnJp/Tcrc4eHS8wDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLZml4dHVyZS1pZHAwIBcNMjYxMjE1MTk0MDM2WhgPMjEyNjExMjExOTQwMzZaMBYxFDASBgNVBAMMC2ZpeHR1cmUtaWRwMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAx9xMB2TXfRRZ1qObOj59JBQEmmbf15fWpe5voYtCoEH2CdLeA1dLRX7NH+AUCmubTsntcVxQoNKcQGeyv+GJFlZ7RI8ZduDXGX+OkVz12Q043ila1VGLNRq4djtNKxpb7u3lvpAkFcFSJi+8zfm0CuiQohrH5N6xd5gnKZngH/mHexYi4WD99CTYTfkIjbrQVl2SdbEwsl76gwUTIUmJzkTXXaJebDYcRfVzHhIcHqOo7XI7gj/C+in8iFhAdYQU5PFmaURE3f/4pZbPY6K8nCcxi4sOFM2pL/AbBU9CyPD14WR1UjSrTL0Cd9TKKnNg5SgIQsvUif75VgeB/NP6nwIDAQABo1MwUTAdBgNVHQ4EFgQUGzj7htF6XEf6Gq3quXr00jMGV78wHwYDVR0jBBgwFoAUGzj7htF6XEf6Gq3quXr00jMGV78wDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAT3ma6L2i5qm/YH9V5gJbfwtjUtPSHyWmPrDiKl5OJJe16UXs+0iNDyHVQy6Wzb84XYrM+Dd9kJy2jOsZGMMqHMKAFIs5yBEuDvr69tGAdT/+CbAl80H16+Gvou9DpsDTDYPcR9tmNEZIzkVdwUuazxGXMTG+OZVmwx/dr+8t9/GCCKTMmo/eXsgbJBxScTbZM325EaiZSS1fv6RORJ5v3XqGo+QRAx99dgKDVKDgwiFg64CYYzHDbON7sbY5Inwb4yJYSoVwgOGAsc7Gq9xMjaI99qtLNCrhePPiGi7YQ3SkS88iIGi/eTmxb3Dl0ofO8VNnt1gIm31CsRUe8+h4Fg==)SAMLFIXTURE";

inline constexpr char OTHER_CERTIFICATE[] = R"SAMLFIXTURE(MIIDEzCCAfugAwIBAgIUScXJDhfxGqYeJ8d/smVhDGdAwZAwDQYJKoZIhvcNAQELBQAwGDEWMBQGA1UEAwwNZml4dHVyZS1vdGhlcjAgFw0yNjEyMTUxOTQwMzZaGA8yMTI2MTEyMTE5NDAzNlowGDEWMBQGA1UEAwwNZml4dHVyZS1vdGhlcjCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAJg+Sekla+R/gaAsG5Xgh6Hcv3+A1Ue9fd6bEJuKi6lZiAsPxMiDliCF4IatUjmluQEr1qi97ZwwgJH18nnIsa4D6ffC3PAu39NQXdOxFWCfNxxkoNvEe4Z/dDB+cE2qNifV7Su2OuHaiTTmM8N8147FREusd/1NYy/kpv0Ie02EadCnrM1P69I05/vYHZeTrugOIJzWx91evFE3BWy/U2E3xwsPVoTEUinTholfpSy0TD3O9UggDyFeTwF+P66Jb0Mm1gkMtX+rmQpG+CPIax1sBhe6vEx0m6tfJLKyah6sx3ZOOcOtlP2w/uu4osfD1a67gaMnLprfQ+FAt2PHQK8CAwEAAaNTMFEwHQYDVR0OBBYEFDbdcTZK0SsGXFI5A6XoGej+SGu8MB8GA1UdIwQYMBaAFDbdcTZK0SsGXFI5A6XoGej+SGu8MA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAJdds92+pfqVlSSzE0H8/p9LuWRhr03dERHbwJbchYg6CzUxLAXp11EWUi97XSTV4pvcLkk4GcWbosq+hn9QP1zAJpRyY8ugMP42yS2dAK++aJXeUyaOjDgGbnFFSz2aVSUcqZNdousXozQNgFFyF7eQlXuQGZ9esovdje5iuxCS9nrfG/XlZlf0VAJrk5tBBBFyzeYFoiOEc26ORpVQ2cMjwF+RFcvpzVnqBSmo8hlUqtiudG25qkl1iiy/Q5LH/hJQraIOnTrgHAR/ND/CqPNwldpnWXuDC622JhNsMZHY25Lk2psJNiEjjdRED/SDBXaVxwJkuxeTxuNK3xS8oF8=)SAMLFIXTURE";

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
        "der_base64": "MIIDDzCCAfegAwIBAgIUZnIuf05S9PzCJXnJp/Tcrc4eHS8wDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLZml4dHVyZS1pZHAwIBcNMjYxMjE1MTk0MDM2WhgPMjEyNjExMjExOTQwMzZaMBYxFDASBgNVBAMMC2ZpeHR1cmUtaWRwMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAx9xMB2TXfRRZ1qObOj59JBQEmmbf15fWpe5voYtCoEH2CdLeA1dLRX7NH+AUCmubTsntcVxQoNKcQGeyv+GJFlZ7RI8ZduDXGX+OkVz12Q043ila1VGLNRq4djtNKxpb7u3lvpAkFcFSJi+8zfm0CuiQohrH5N6xd5gnKZngH/mHexYi4WD99CTYTfkIjbrQVl2SdbEwsl76gwUTIUmJzkTXXaJebDYcRfVzHhIcHqOo7XI7gj/C+in8iFhAdYQU5PFmaURE3f/4pZbPY6K8nCcxi4sOFM2pL/AbBU9CyPD14WR1UjSrTL0Cd9TKKnNg5SgIQsvUif75VgeB/NP6nwIDAQABo1MwUTAdBgNVHQ4EFgQUGzj7htF6XEf6Gq3quXr00jMGV78wHwYDVR0jBBgwFoAUGzj7htF6XEf6Gq3quXr00jMGV78wDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAT3ma6L2i5qm/YH9V5gJbfwtjUtPSHyWmPrDiKl5OJJe16UXs+0iNDyHVQy6Wzb84XYrM+Dd9kJy2jOsZGMMqHMKAFIs5yBEuDvr69tGAdT/+CbAl80H16+Gvou9DpsDTDYPcR9tmNEZIzkVdwUuazxGXMTG+OZVmwx/dr+8t9/GCCKTMmo/eXsgbJBxScTbZM325EaiZSS1fv6RORJ5v3XqGo+QRAx99dgKDVKDgwiFg64CYYzHDbON7sbY5Inwb4yJYSoVwgOGAsc7Gq9xMjaI99qtLNCrhePPiGi7YQ3SkS88iIGi/eTmxb3Dl0ofO8VNnt1gIm31CsRUe8+h4Fg=="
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
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQDH3EwHZNd9FFnW
o5s6Pn0kFASaZt/Xl9al7m+hi0KgQfYJ0t4DV0tFfs0f4BQKa5tOye1xXFCg0pxA
Z7K/4YkWVntEjxl24NcZf46RXPXZDTjeKVrVUYs1Grh2O00rGlvu7eW+kCQVwVIm
L7zN+bQK6JCiGsfk3rF3mCcpmeAf+Yd7FiLhYP30JNhN+QiNutBWXZJ1sTCyXvqD
BRMhSYnORNddol5sNhxF9XMeEhweo6jtcjuCP8L6KfyIWEB1hBTk8WZpRETd//il
ls9jorycJzGLiw4Uzakv8BsFT0LI8PXhZHVSNKtMvQJ31Moqc2DlKAhCy9SJ/vlW
B4H80/qfAgMBAAECggEANOd3qK1k7VMpxMtiF7Ta42X5IfYBYsxqoVnQau62ID3V
pxwOcMv2vNqn6bwjEe8SGXUSSWOqZCfb/KB2jJxi8WrLDobisrkptzIwxwHYgjAh
0Y0Y4kbHlrMQCRwBfVto4oJOwnbdVnTqDfms/MkQg6K0RnTYXRkl2QaJt1VoIo4u
5PqZFbOwkP22zG0OylrYz3uIzUXXK2AzoWQW0sVcY2Rc+YPVnXdA0AA6fay0bFjq
THwPhzW+XWz6u0aZgfMRzpvVj449c0VFVeQfJcdTAW1UCskW9/bK3rSwECzt/qmW
GoVtCBGwJ0nj1E80Vae2HB/iYAc0Kb8Bqtpf54AmwQKBgQDy1V4JtPDPreClrq+5
eYcQcC3WkOULPtoH+9RmKCkHFIzNIF3SNuvSW+lwRscdSdemBvQp+mqegssS7yFT
agrdYkRfpCTcIIYW0+rHDfv7SVBjxksrwDjRKF7Wt8/wNKx1wON52w1XiAl126Oc
hdovd+OwPWrsIbB2N0WauEHMpwKBgQDSsnJqgiJKa5jJWHTDqnXuYMfIg3tkD5iP
GmhVv4OSAJlmSy+qO9RRt4Ekk4q2r0uHkoVyWHlkKy01nxj82x80TFjK3duhnq7S
Ax13koffW3O8Hqihj+/DOt5Qr4bJdyxn+7yqSAKM1UH+jwsYrPrEpHyeYejYGhuy
2HSnyUNJSQKBgFFcV+OcskqDEY+xlcLpCu3hCBqp9XPtHRQrtiB8ODLdGcfonka+
jAixLuelbzVK9mv0TH58Hpj5bZzsbhgKoZVHRW1eC9ONOiAP5MvIzbKF/99OIwWH
pAHAKvZ6I7txio7xj8XWNQQs2i6Y5pqc5ludKbZ0/YwcRYl2P2X1cmZlAoGAZMnD
/bsemCb8QWS1BlxmaY+WQg7TWbw0KFBjlJE2aQMsXkidFnvkRurXNh31/wm/wayP
dXFpMEePKtVeaKaROL1ExFZ4l8mGqyOeVvKbWHcw1856sD5gXS2t5z7v5TPC5EMB
rxsfTSs+lHzsu/MTSjm8+y6u6aEjmtv8gb6/FzECgYBIv52bz1UukonlpnGIEwDP
Rm9BKZKL7IOxVhiktjonv2DnuismXvb/0e4Tx6NJ4QF+MxPdHJdq9Z3FmHmuh7ko
lPMBD7dPg97AU0L7hRBZaOk4OIuAWiS6ucLrvJQgg2K7zPAcu0bP4dgaA3X+gRYL
2kcpZI39AdSfhVcFX/+tnA==
-----END PRIVATE KEY-----
)SAMLFIXTURE";

inline constexpr char IDP_METADATA[] = R"SAMLFIXTURE(<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.example.org/idp"><md:Extensions><x:Ignored xmlns:x="urn:example">content that the process ignores</x:Ignored></md:Extensions><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>MIIDDzCCAfegAwIBAgIUZnIuf05S9PzCJXnJp/Tcrc4eHS8wDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLZml4dHVyZS1pZHAwIBcNMjYxMjE1MTk0MDM2WhgPMjEyNjExMjExOTQwMzZaMBYxFDASBgNVBAMMC2ZpeHR1cmUtaWRwMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAx9xMB2TXfRRZ1qObOj59JBQEmmbf15fWpe5voYtCoEH2CdLeA1dLRX7NH+AUCmubTsntcVxQoNKcQGeyv+GJFlZ7RI8ZduDXGX+OkVz12Q043ila1VGLNRq4djtNKxpb7u3lvpAkFcFSJi+8zfm0CuiQohrH5N6xd5gnKZngH/mHexYi4WD99CTYTfkIjbrQVl2SdbEwsl76gwUTIUmJzkTXXaJebDYcRfVzHhIcHqOo7XI7gj/C+in8iFhAdYQU5PFmaURE3f/4pZbPY6K8nCcxi4sOFM2pL/AbBU9CyPD14WR1UjSrTL0Cd9TKKnNg5SgIQsvUif75VgeB/NP6nwIDAQABo1MwUTAdBgNVHQ4EFgQUGzj7htF6XEf6Gq3quXr00jMGV78wHwYDVR0jBBgwFoAUGzj7htF6XEf6Gq3quXr00jMGV78wDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAT3ma6L2i5qm/YH9V5gJbfwtjUtPSHyWmPrDiKl5OJJe16UXs+0iNDyHVQy6Wzb84XYrM+Dd9kJy2jOsZGMMqHMKAFIs5yBEuDvr69tGAdT/+CbAl80H16+Gvou9DpsDTDYPcR9tmNEZIzkVdwUuazxGXMTG+OZVmwx/dr+8t9/GCCKTMmo/eXsgbJBxScTbZM325EaiZSS1fv6RORJ5v3XqGo+QRAx99dgKDVKDgwiFg64CYYzHDbON7sbY5Inwb4yJYSoVwgOGAsc7Gq9xMjaI99qtLNCrhePPiGi7YQ3SkS88iIGi/eTmxb3Dl0ofO8VNnt1gIm31CsRUe8+h4Fg==</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.org/slo" ResponseLocation="https://idp.example.org/slo-response"/><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.org/sso"/></md:IDPSSODescriptor><md:Organization><md:OrganizationName xml:lang="en">Example</md:OrganizationName></md:Organization></md:EntityDescriptor>
)SAMLFIXTURE";

inline constexpr char IDP_ENTITY_ID[] = R"SAMLFIXTURE(https://idp.example.org/idp)SAMLFIXTURE";
