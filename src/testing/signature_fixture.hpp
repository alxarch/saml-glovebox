// The signed SAML messages and the local process files of the C++ tests.
// They are made by test/saml.py and the test helpers. Do not edit them by hand.
#pragma once

inline constexpr char SIGNED_RESPONSE[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_r1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>mtdu7seoybJ8kdn5H7IeUsZ28obZsXkU3qug3TyQIL4=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>o8VRRPu+/yJOaJNjdNh2XYwSO0bhKIjIOiHgs9XSi+fadXPOBeddswQDMfTRa6ZJ
0tIA0TBNWkS7qXz5MGfPf7AB3W4eADLWafyNpHwH1heI8NncI5PzYu6/RnHczdAa
/KM+Ny57vzlHxiYwhuZYcU0SuEJIA0Aw12d2QzgwvBHBPBMpAN7ZZn11z/stPapa
Zm9voHD5nttxqAhMy8FRjAfqUWUeA6DvkXlWaUW7h+1xiS2Nh1z/uARvVsgzeng2
SOPziNpAlbSk0rYByua0wJkMk1LNUON5fPjT9dWJ4u8egNiIgqLEB+IvOoUoW79f
q3Recg25ynqgxJM4NfD1cw==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>user@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_ASSERTION[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_a1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>ztvqtrBQO8q720uDklqHeMve9eWu0Eas7cqMOVedCLE=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>gRo1CyK3aIOTKwO6k3xRneXsE6w5RqB5dzi2H+oIxHhIvvxmkP7GrrSVhGk2xWdM
cOSFeCrRJ7sfmtq/6tpVNUg2x8/vBLCqDZHXYmUhgTUvAn+3LNFKuvks30D6uk91
5Zq9ChIpXmr9CXXoW7TMl91ncg8YNMkoiptBWQ+8YdSU76OGlFjzuFUrd81k1w1Z
f3+Sb09Cmo5PzDN+gzbLNRCAzo8SUJjSOK0zUw97o2n/VteR8j7B3pMjDxbS9I87
PAGI0Aa5N+Mmcl2T3oqgMBIUUsY7MzQhaZBu5v9Is8Ox/tQei3XSD6Fh0Ipc7z86
IeWHQrNQCuEhRSwvQJEYcQ==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>user@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_RESPONSE_OTHER_ASSERTION[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_r1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>16TzRwc2uwewG/VdAKMAGumMBJJFOtThg8xQsBpGWBY=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>DiG5ftTRJ9aSgraZ02ViJDhid0AHDzPeMyPWTZz1p79lah26XuSWm/KPuXhApfsX
gnPe6Iq1BCwuQwMLDrF/uSVFbO/VX+vYvSTw7ahG2pVWCO/T2sFC86lb1y8jM2I/
Y5SoFhiYjOaeuzsz0YMr8Tj9mFQURS4tPp3mkFF1FGf0rjRiylI7QVGc5OsRGJmg
iZGW99hwBZ8fIK+mL/c8a9LM1M7p7kqpQkyd8EvQayGNomxzPcobLBffikC3ElwU
Q/lN/aJ2MaaqPQlzeCWH3fpnzIZlCF+NcZSTocGFMg5JvIrFxmfVSZRzJSutoDHI
+4fsGIdJoIBLMvzaRhNHMA==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://other.example.org/idp</saml:Issuer><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>user@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_RESPONSE_ISSUER_FORMAT[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer Format="urn:oasis:names:tc:SAML:2.0:nameid-format:entity">https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_r1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>JjQpoN31uzvRX2lhFQVyBo5f8i58qBP6XGaJP4Rygdk=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>ZlWm5m8SFO4hQbSMMjwQRdlsPc8fyyVT1prN7J8MV9jHQLjod0x4JG8lVNo4oGDJ
FWgfNoV1OcXC7O2PsKUI9qfB5FHkOqM5598t7npaJD3NNxmt92+gfNJpndyFRGrb
iDaeRbZCbsFqSUDes/fNIJxMt+F40J8v7yT8LQJl2nFwVDEVqsZ3cYRZIXb+K5/9
8d37wa8NoU9Sn3bK6ohMFAwZykQALk4nN7JStJX43Y59FtdfvnNqOWYmubRuIEO9
I+qJoRszEz8cgs0RkmxTREVpAnXFZr701viNzaxYhbzFNCIFUUu3undt8kRlOuN/
OCM/jiwJn+xkpw6i7vz7aw==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_ASSERTION_ADVICE[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_a1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>Q47EEhURtdZ0xTcTGL2z/ygUe0hVklCWCj+5Vpt6hWc=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>B4uGn5gg1tmAeXUalY1Mr1OTn9LTItS8fGb8TKw9kwl2hvXfh3ERm/V/S5KpW1hj
ItoKM9jbV66EW17j74pXSktCT9ejdhXR1tC2vmcGU9dlsWM+SW1YanDBNejhJXVF
ZSeiH9XGzL4l5gWUqkm/26ApRiCeb9/H77vNF8XTo0NQLjPxDumFCcxrEw+vZW4K
q8TjHpDt3XvQkiiy/jYtO7L+tVSMrAtjPRsOeNRxOQw6AhPtjPPDqsykU/4IKhDk
Avbmcrb1HC2ML6o68XiCJ2pKLxoytLbBNzpEIuI6fTn8rpKapgMRu9XOJTXjUBzU
OgiM16wh5PT+0cYDn/Rm8g==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><saml:Advice><saml:Assertion ID="_advice" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>advice@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></saml:Advice><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>user@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_ASSERTION_BAD_ADVICE[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_a1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>Xnomog5t0WrsYleDFHsWrX/8cprCDdL7BcvK1j/2OsI=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>Hrla79p9W0lN7cklboN/LDQ1d4qMs4lXBmTxVIsEN5QmF+G1SECifdc1PsaJ/5a9
4LSTHpWN0VUILtnRCbcdSWmzNTpe/aR0KYdwOJdcgdXDcprMAOMACxIV8X9swWjg
sW6tvVB1aQeSiB7iDIKHMYOgPRwgh01avDpDN5I/U59o5IgjPQRoYQUL98b32+cr
fik9uXtJjwl8yXx5jRxiSTv2ES4dSdRKU84dvN/hE+jzoHLunTEh4evPS0x7Ee2v
EHn1XGkJ001sZ8Px+q6ybA+bev6Dyy/tK0ZT/IkkWE+62E0Pi5DmGYcNHebJM201
Ofidf2GPYj8bDTtPl6kbfA==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><saml:Advice><saml:Assertion ID="_advice" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_advice"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>advice@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></saml:Advice><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>user@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_RESPONSE_EVIL_PREFIX[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_r1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>qwVN9DZ2X7MaqJ6l1dpQRq0go1ZnH3UdzAjTGlxib9c=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>tmL7TxeNUVtqWlwpUCHIDdqMHh+tg3R5wOESbsORyG7+L+upQ+KNGwY2/vHW9LDH
eVI2yZsOAl+4qIExB3CPiE2FEObQEPDhHHfTqbLq0dsLYynxEwrHFwOwihJhS4/X
hFXNG8l+6SyFXmppUEXP/421k2StD5AIb217PVG2bJE4H5UJXv/92ARqLEj2j7xL
awixC2WqSwMo28e7mBAUNaosc7mp1nfVbb2q06zenmi74WkubzO+4CGZwluCq2F0
kLN8pDEJ6xoUTepUH3dCZ90wJNWd3/mwYoWwd5Nd5ZOPeEnv3C7hN0PTZK8wryc8
r9U3xJSFQlbwYgyGCBygSw==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion xmlns:saml="urn:evil" ID="_e1"><saml:Issuer>x</saml:Issuer>evil</saml:Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_RESPONSE_EVIL_DEFAULT[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_r1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>z2RB6/Ej2kl63Hf/cZeLtNeDAkpy6vo+sk9Wp5LhxHM=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>ZunZ4/OkoaULNkAOdy5jpOlDr4Qdj0DJb9iaIyWKPfW8foff/oXdV6Qu0gWfa0FT
QqTlKSHUM6KLosmNCXqyS15wrvd6bNYC8n6QsY6W8+cVDqEcW50n6T0UZuXQcHS9
z9Ylln4etBuLTK8Y/GmrR8DjcfYRmBlXpnBouIir+jO2QEfmln9XEp30/wvlYBQA
YAk4+ynPdFFU+JkDdwd8PYCzwiBgAljzB5Luost4f2kXmOQu9C5BZ9AHzkGgS9aT
ME7V6ihfc1xGcdqfO704ag3G6LP4APzqWjGiYYAIIcdy2TZPwzybjKe5XEhLbvsP
dNCibe/f/H5IGXxVdrH+lQ==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><Assertion xmlns="urn:evil" ID="_e2">evil</Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_RESPONSE_EVIL_NO_NS[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_r1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>xzx3sXb+XNj7AtQ3Q4qI/woKm6vdSUnSd0hDT0klO/A=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>G13Nz0wgEIw4tLXb2l8nFnNfOdJejA9Sk0N7n9kkQdi0QO/GPKnfG55Hw9IWuthq
8UguNWlIpMQL4ozMlBELXcsTGyZYUtq/dEwNfgE+cBtlyK0egCDhCTx56w5KxUgt
cDdhuJSAfvQTDGwVJJ/5LME4OLpXUilpBI0/BZWiK9Xp/pQuD1uw1+KBe1BEXZhr
2aKoabgWeIPuB5eljZ6QMnG13DclnZyKA1ubnOBWziG76D3nqZJSFDO3o8yAJ+8B
eDxd1SiH/TabypVS7mWrKJW9cFfeBwioP2AFcBVaGSN9l8j6TqQYIDiNPpltNvfX
eJV4if7EZIpZu4Q+bIJx3Q==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><Assertion ID="_e3">evil</Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_NESTED[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><samlp:Extensions><Signed ID="_s1"><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_s1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>tWKArTUnkCKxVFPFX8y53iXUrneX/dq4keRpxRdiHN0=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>Cz4EejzWeDIzyR5iUgcE5ehIQD3zZblESxGLviJQF4YcwnVqzF8+oAqY8pxX8d8D
QLpvmkwlh8+jC45Cj8h3dZ+XbYeXhZxQUSlL+fTEEDJiEXWKlfByHGcYtd/QQQqP
bzHoJatNw9vHf7rpRGQj94B11oPgOsQbPYjkiN4LPD//e0CWi70HFnX/HVJJ/o3X
qI3J1UmzC91JUdApKuj/k5M83EEgA7kvrmWB09O77rMxMXIC/vU3p9tVfjydXMXz
E9SVcJoHb9fsaTr7XnE/Av4jSu951+eKIkoIqzvTD6TcR8iPgt6666yCPuQUS6QR
A71g1HTToQiFRCg6BUMpZg==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><Signed ID="_s2"><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_s2"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>G2gZaGKfF4MmC6M0SscZiwAf7N48Ymmhwxar5/VwmVs=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>VrkT//4PZXaxHYtcxppVbLOuKGjYJ78OX24tBo+zSfJIjAyxdA2jU3TEkZ1Q5Tqd
4zIQlDeUXNvzMHs17HG7oylTGrrf8NEUFBHuP2De4B+qbfDJ07c68Vnffb7yJn5w
rsO0fjCyxWDxS0RGeRXwAfzbrT2ISsZEkk+iItISY6F2YXsNfK49qExTRTBNpk3L
KuJa5G4nFtYLfQLm64284sT90xkMlqXUD56FfFFFglDCmy2MmpnVGOV0AQazDWjH
5gw9jJwKuTSfqgvoP3+B982wJJ513yDF9rVGVz3u15LMgL+Xzg+mpORPSw4Jlzjb
W+iIIVBdFg5xqiz58OjBLw==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature></Signed></Signed></samlp:Extensions></samlp:Response>
)SAMLFIXTURE";

inline constexpr char IDP_METADATA_TWO_CERTS[] = R"SAMLFIXTURE(<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.example.org/idp"><md:Extensions><x:Ignored xmlns:x="urn:example">content that the process ignores</x:Ignored></md:Extensions><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>MIIDEzCCAfugAwIBAgIUIqzl7Dv1mCrfJBuAjfo4ujsv9bMwDQYJKoZIhvcNAQELBQAwGDEWMBQGA1UEAwwNZml4dHVyZS1vdGhlcjAgFw0yNjEyMTUxOTM5MTJaGA8yMTI2MTEyMTE5MzkxMlowGDEWMBQGA1UEAwwNZml4dHVyZS1vdGhlcjCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAPuWr+epM0dgdJxxLShZCaekQThBwHr6Lh3SGr6iuQY6sHmca79Htb0EfYSR3UBMA4nAM6KljhEp47c/Z/uKSCvS17NW9GOH4hEGNKsW1mA58+pzbURcPxFGi3dYqA68eIA+x+Om6B7rIOYsv5UddtbeQKLSQn00ci+iJNSnIy2qIOICQ9hF+JKjEVRm/unNka6+at9ugTqBbfiunadM90VO9C5xiUUOLIfJAXOKfxUdKjA0DyYfaJ87knuPjPq6TSZlFXhWeDYA2yXqYG/OCSkUhU7uIVP0O99kikC2YRaC6ThagzArjsOQQj0m2w+5CBxEziEUNxGTu/Vni7hxBqsCAwEAAaNTMFEwHQYDVR0OBBYEFOsAweK2WvqCUoOpv0p7pF95yWl1MB8GA1UdIwQYMBaAFOsAweK2WvqCUoOpv0p7pF95yWl1MA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAHMA4pETGWeYmSmv5e1NRKbWNM3tM8rGLiJH/tHgr12wmstx0rO8oCXnyORSQhfCMpTSOxK6/NpmpupGm+ZhJ8+73pxqsqf0eXI21eKz4d75xqbvCWuRBtqMdu1rTOsxYwTke/CuPP7WUXX6rHFI9J4DR15PA6reTn0WudwDlhQqTCV1mleKocfdkDG04VExQ45bHIPM3o8nrlRr4lHwFxoQcBLKGVvvZ1Lp6efbtDPV9gLH4m7zksUVVW01D3oLOgXYSqdAOratMWrd5mizFEH3Z8ON8Zs3k0cKu1GUkzItFD9cluJWlC9F9uuFB164w5T7NWLcVha+wRykmudpgfA=</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>MIIDDzCCAfegAwIBAgIUBJO8+3P310E/qRYSe9LGvxPPW1cwDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLZml4dHVyZS1pZHAwIBcNMjYxMjE1MTkzOTEyWhgPMjEyNjExMjExOTM5MTJaMBYxFDASBgNVBAMMC2ZpeHR1cmUtaWRwMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxfxLzr+QDbGUsTPprE3jHfrBh9Scnh2BWI8UWyrBYzqghmpWixKxIwwN2wXN59t3X2MEYDsAU4oYM1JkBjecdv1a5qgZVirbFz/WYQygTdrLafGYhBqunHuDK6Vqz/hly23XRWvZXu2q7WxG5RGaXrScOXiBI+FaV5eA4cHtQGiWWjefUaZLXh8MSWUUJWlyRxPQLFw4MBDXeCtXa7eJx/MFY0M5+qfs82/TcubJ2v85S3tFCEHmTRbWSBfEP1FsBGO/sNFsfrYr4BiOcv5xg6C8spHWttsK68gzGDUqsQt4ctoewCAR6XZPHQhH+8Wg7az6juDYQNAlxxH5uxoJNwIDAQABo1MwUTAdBgNVHQ4EFgQUFnlk/fIfpfqsV2duqYTYoJHvmIMwHwYDVR0jBBgwFoAUFnlk/fIfpfqsV2duqYTYoJHvmIMwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAnyUCZxfjwM5Cavmk+5MDZjR2lCb1on1+1n6pFLtMsVdpO/dNr3+ZdXeUUS/IdnOTUKdtCaDmI6Pb5TACOiCDGT01Wnu/H9Hw/YNpyX52QRh3yz5SUQVkHdVRREm2DQ8NIBokdp2H0axDqEcCUCq+EVvr9Nwi6hLxjtKMoSLpfzVLSoIWdW9H9SDHg+RkyNBgpZEwZb22rUbGtrhxBYem5ebLs3z8kVp3zjlu+hqX9QqavKqpnYcdn+O6NdGCBAjRorb27W+9t2fzx0/DpQhscGZnq5xbMEcjHgaAbyQvEW1489iYRODNRNQK9q+d+Xq83KLYBB6yDwU6UsKIKKiRow==</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.org/slo" ResponseLocation="https://idp.example.org/slo-response"/><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.org/sso"/></md:IDPSSODescriptor><md:Organization><md:OrganizationName xml:lang="en">Example</md:OrganizationName></md:Organization></md:EntityDescriptor>
)SAMLFIXTURE";

inline constexpr char CERTIFICATE[] = R"SAMLFIXTURE(MIIDDzCCAfegAwIBAgIUBJO8+3P310E/qRYSe9LGvxPPW1cwDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLZml4dHVyZS1pZHAwIBcNMjYxMjE1MTkzOTEyWhgPMjEyNjExMjExOTM5MTJaMBYxFDASBgNVBAMMC2ZpeHR1cmUtaWRwMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxfxLzr+QDbGUsTPprE3jHfrBh9Scnh2BWI8UWyrBYzqghmpWixKxIwwN2wXN59t3X2MEYDsAU4oYM1JkBjecdv1a5qgZVirbFz/WYQygTdrLafGYhBqunHuDK6Vqz/hly23XRWvZXu2q7WxG5RGaXrScOXiBI+FaV5eA4cHtQGiWWjefUaZLXh8MSWUUJWlyRxPQLFw4MBDXeCtXa7eJx/MFY0M5+qfs82/TcubJ2v85S3tFCEHmTRbWSBfEP1FsBGO/sNFsfrYr4BiOcv5xg6C8spHWttsK68gzGDUqsQt4ctoewCAR6XZPHQhH+8Wg7az6juDYQNAlxxH5uxoJNwIDAQABo1MwUTAdBgNVHQ4EFgQUFnlk/fIfpfqsV2duqYTYoJHvmIMwHwYDVR0jBBgwFoAUFnlk/fIfpfqsV2duqYTYoJHvmIMwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAnyUCZxfjwM5Cavmk+5MDZjR2lCb1on1+1n6pFLtMsVdpO/dNr3+ZdXeUUS/IdnOTUKdtCaDmI6Pb5TACOiCDGT01Wnu/H9Hw/YNpyX52QRh3yz5SUQVkHdVRREm2DQ8NIBokdp2H0axDqEcCUCq+EVvr9Nwi6hLxjtKMoSLpfzVLSoIWdW9H9SDHg+RkyNBgpZEwZb22rUbGtrhxBYem5ebLs3z8kVp3zjlu+hqX9QqavKqpnYcdn+O6NdGCBAjRorb27W+9t2fzx0/DpQhscGZnq5xbMEcjHgaAbyQvEW1489iYRODNRNQK9q+d+Xq83KLYBB6yDwU6UsKIKKiRow==)SAMLFIXTURE";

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
        "der_base64": "MIIDDzCCAfegAwIBAgIUBJO8+3P310E/qRYSe9LGvxPPW1cwDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLZml4dHVyZS1pZHAwIBcNMjYxMjE1MTkzOTEyWhgPMjEyNjExMjExOTM5MTJaMBYxFDASBgNVBAMMC2ZpeHR1cmUtaWRwMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxfxLzr+QDbGUsTPprE3jHfrBh9Scnh2BWI8UWyrBYzqghmpWixKxIwwN2wXN59t3X2MEYDsAU4oYM1JkBjecdv1a5qgZVirbFz/WYQygTdrLafGYhBqunHuDK6Vqz/hly23XRWvZXu2q7WxG5RGaXrScOXiBI+FaV5eA4cHtQGiWWjefUaZLXh8MSWUUJWlyRxPQLFw4MBDXeCtXa7eJx/MFY0M5+qfs82/TcubJ2v85S3tFCEHmTRbWSBfEP1FsBGO/sNFsfrYr4BiOcv5xg6C8spHWttsK68gzGDUqsQt4ctoewCAR6XZPHQhH+8Wg7az6juDYQNAlxxH5uxoJNwIDAQABo1MwUTAdBgNVHQ4EFgQUFnlk/fIfpfqsV2duqYTYoJHvmIMwHwYDVR0jBBgwFoAUFnlk/fIfpfqsV2duqYTYoJHvmIMwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAnyUCZxfjwM5Cavmk+5MDZjR2lCb1on1+1n6pFLtMsVdpO/dNr3+ZdXeUUS/IdnOTUKdtCaDmI6Pb5TACOiCDGT01Wnu/H9Hw/YNpyX52QRh3yz5SUQVkHdVRREm2DQ8NIBokdp2H0axDqEcCUCq+EVvr9Nwi6hLxjtKMoSLpfzVLSoIWdW9H9SDHg+RkyNBgpZEwZb22rUbGtrhxBYem5ebLs3z8kVp3zjlu+hqX9QqavKqpnYcdn+O6NdGCBAjRorb27W+9t2fzx0/DpQhscGZnq5xbMEcjHgaAbyQvEW1489iYRODNRNQK9q+d+Xq83KLYBB6yDwU6UsKIKKiRow=="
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
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDF/EvOv5ANsZSx
M+msTeMd+sGH1JyeHYFYjxRbKsFjOqCGalaLErEjDA3bBc3n23dfYwRgOwBTihgz
UmQGN5x2/VrmqBlWKtsXP9ZhDKBN2stp8ZiEGq6ce4MrpWrP+GXLbddFa9le7art
bEblEZpetJw5eIEj4VpXl4Dhwe1AaJZaN59RpkteHwxJZRQlaXJHE9AsXDgwENd4
K1drt4nH8wVjQzn6p+zzb9Ny5sna/zlLe0UIQeZNFtZIF8Q/UWwEY7+w0Wx+tivg
GI5y/nGDoLyykda22wrryDMYNSqxC3hy2h7AIBHpdk8dCEf7xaDtrPqO4NhA0CXH
Efm7Ggk3AgMBAAECggEAM9RO8iJS70rIPrV03D8NkEkXRdxCXeAiftECBrXEJ5pu
8JFA86pihea/b9FurF5XOzjcKeb4OGZj3HeaqMgBJWNA2zYxX83bShRTpldcVdVL
wAHXp+mmQV/SIGhu9F+2IlGwc8N+havZPctFKe14SIemiCMER6TUdi66th8C4YOp
SkOoX7cz1j7anetFNJLWnX94+rkceUnOIttidqC0qGqol9yyYzN/w/1ljRPDVExK
+QlPzd4QFuTkxm03n1YJTh4SzeAUNH8UPbUzWDC+AmAfpwFph3NqNKqB9cFPHCv2
RBc/NATanUuCGyk9pGNCpBfmyI1G1LiLaTuBO6IaDQKBgQD3FrfJZcszSvoo3kxX
Ij6bcI8YoNZ4/6pF4IxQaBLGYWLDEfqshVdllrCX/JGVDA9L8Lvii1vp5aO+O/Mr
sw6ULos76eia4z87HAqA5VXPNTsEH9iIMMuDsYRuvodBkifILY+FtbgOzKZyNon2
vcDMAnYSmr0h6lg7LpeHvqM/TQKBgQDNIDnOolJeMQV+426y8VXmVDFu5Z/TnE74
uDHGcQIGjYazo2JoYUTvbqKqHsL2ZBcdRRPQDbDUMulQann9nDHh/LISHvpGk1Ia
c72zOlnWmMOPxqRg/bOlouX0MxLRqhcyx8ltAsul8NRCPKb3YiFYoA/Z2oS50mw+
714BZtdwkwKBgQDvD9vhz8s6ZWCEChByfX91hQHuIi9gAn0L/qXDZe5EYhTcB5kx
MhHNCG7znjp8qp5iKxidp5fWRYiXlglATo3ccOvlm/qhYRzcY9UFwN21DRt8chNe
MVe2oxouy8ixeGdlFi+2fosGRpsEBiCVyiGvQPJcLbqwBbw4Bmw1ugzYQQKBgByw
WyVpUnfWB1y91me0lT0HnXpTJ01jWTA0ItIMUCo2dRZ+zW6n3ApYwOtmLgJj8U+o
r6Kzp32mOTeEDNfJlrhyrT0XlA124U7NzURZ7uKyrvdW4vqlwRBzfhHvarxkO6Zg
hu12LKFi020IKpoC4YMRr+XaSCHtKjKLK+yqQ4t9AoGAA12q0kxjbfk1Mjoi6OT/
0xxlc0mNyinrM0qnJktoJIOnh2DUoSlp8QIkz/SL0mxPCBKqeMNhGuuhWrM/wXbl
0mkRIyXEhBBOLYRVir5O+vu/ydOoqvsVvADKCksOF2S0qvULtuvvHWqkGtaOMciD
Yuu/yR9fMXFyVCdY5Pybrxo=
-----END PRIVATE KEY-----
)SAMLFIXTURE";

inline constexpr char IDP_METADATA[] = R"SAMLFIXTURE(<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.example.org/idp"><md:Extensions><x:Ignored xmlns:x="urn:example">content that the process ignores</x:Ignored></md:Extensions><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>MIIDDzCCAfegAwIBAgIUBJO8+3P310E/qRYSe9LGvxPPW1cwDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLZml4dHVyZS1pZHAwIBcNMjYxMjE1MTkzOTEyWhgPMjEyNjExMjExOTM5MTJaMBYxFDASBgNVBAMMC2ZpeHR1cmUtaWRwMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxfxLzr+QDbGUsTPprE3jHfrBh9Scnh2BWI8UWyrBYzqghmpWixKxIwwN2wXN59t3X2MEYDsAU4oYM1JkBjecdv1a5qgZVirbFz/WYQygTdrLafGYhBqunHuDK6Vqz/hly23XRWvZXu2q7WxG5RGaXrScOXiBI+FaV5eA4cHtQGiWWjefUaZLXh8MSWUUJWlyRxPQLFw4MBDXeCtXa7eJx/MFY0M5+qfs82/TcubJ2v85S3tFCEHmTRbWSBfEP1FsBGO/sNFsfrYr4BiOcv5xg6C8spHWttsK68gzGDUqsQt4ctoewCAR6XZPHQhH+8Wg7az6juDYQNAlxxH5uxoJNwIDAQABo1MwUTAdBgNVHQ4EFgQUFnlk/fIfpfqsV2duqYTYoJHvmIMwHwYDVR0jBBgwFoAUFnlk/fIfpfqsV2duqYTYoJHvmIMwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAnyUCZxfjwM5Cavmk+5MDZjR2lCb1on1+1n6pFLtMsVdpO/dNr3+ZdXeUUS/IdnOTUKdtCaDmI6Pb5TACOiCDGT01Wnu/H9Hw/YNpyX52QRh3yz5SUQVkHdVRREm2DQ8NIBokdp2H0axDqEcCUCq+EVvr9Nwi6hLxjtKMoSLpfzVLSoIWdW9H9SDHg+RkyNBgpZEwZb22rUbGtrhxBYem5ebLs3z8kVp3zjlu+hqX9QqavKqpnYcdn+O6NdGCBAjRorb27W+9t2fzx0/DpQhscGZnq5xbMEcjHgaAbyQvEW1489iYRODNRNQK9q+d+Xq83KLYBB6yDwU6UsKIKKiRow==</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.org/slo" ResponseLocation="https://idp.example.org/slo-response"/><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.org/sso"/></md:IDPSSODescriptor><md:Organization><md:OrganizationName xml:lang="en">Example</md:OrganizationName></md:Organization></md:EntityDescriptor>
)SAMLFIXTURE";

inline constexpr char IDP_ENTITY_ID[] = R"SAMLFIXTURE(https://idp.example.org/idp)SAMLFIXTURE";
