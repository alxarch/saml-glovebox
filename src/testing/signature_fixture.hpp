// The signed SAML messages and the local process files of the C++ tests.
// They are made by test/saml.py and the test helpers. Do not edit them by hand.
#pragma once

inline constexpr char SIGNED_RESPONSE[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_r1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>mtdu7seoybJ8kdn5H7IeUsZ28obZsXkU3qug3TyQIL4=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>dNRGEDr7dLpxOxCQQ+MTUNsVIUDnQV6cu5bgYVbxeqIYe1d9Ap/auX1ezUddhcBN
0l+fBmT05oD3lKl3erTiZ9HAxwktx1eG/wO5eehbNdLGPJvAt7YP+6+RO0o4tcRP
QbmIEGSJHfmmTeZVW1Za6VbN8q0JJx6bJfa3PyBCyyad9hoOc0f9uZViHbkRM2zi
KT2cYdnj3y80NdGsWqtxdZvrnFjaZSWbrE+XqEhCJMevC158t4Iz46lnKqoSJKgT
5Z8j/fOg2Z7verzQ98Vw+ppY1vs6OaiqEML5Y4nKILHD64BvqFOvPvI1YZawTyMy
t3wVq0o6HvnmfIEziBfOsw==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>user@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_ASSERTION[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_a1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>ztvqtrBQO8q720uDklqHeMve9eWu0Eas7cqMOVedCLE=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>cDOq3eoa1rYBOkXRWgAXvS6YzM2EbObaCiVILbNOplzFsH9AzEpRhq74VZRlk281
OY0l8ntYe94HQASN1srtP4LxC0PZvaRA2X8x/fpRrVlLKGUaXBw/0rBWJZjqb56C
5r42LzBu0rLZ9f/LCz55HXJI5yGpZQ6DUqf3aVwQE/UAK3AS2dlOCAf8U/+LCWFR
vj5w+Yfk6S/4ZCYTgFH6IGNZfPpYaoPipD9WfuuQImZZvDOAouLxseZF+cGPgRJ8
pMGbQjUvGd0nNBSZ96HnRNlrND+Wm+RrhbLbF6oeqm2t8Od6UbgIObpoe6jI6zD0
rOJC0LjZkoqt0bLxRQPrXA==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>user@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_RESPONSE_OTHER_ASSERTION[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_r1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>16TzRwc2uwewG/VdAKMAGumMBJJFOtThg8xQsBpGWBY=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>h5mn8oCh4LANtEvB8MviyHzpsdhqD23K6FrqNy+ipc9dkXawm9yOSwsVfvCVgBsx
if/0oPZk4KmLFPq4DCvadPB/saxrBXwjWtQbX3bLy01KTEMifwGY4BCN7b6CYATy
AiR+H4PibhPWtsix/Qc+wVsfTnCU5zSmLjQ93K3iakHaf0+QM0KU0EGX6VovM65A
dAIke2Y3H+vpw/Et8iYpyTtrPTTm0AUZPuVIBHEC908GeKdXSqG6dABKtGP+Dssm
wnroRN737l10oFODXOU3+e9qhzoX1mdFYAhBT1WKTA8RAYZc7ISrFP76SYYjyPNf
jL6znJdUrDZBjTC8tu9IXA==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://other.example.org/idp</saml:Issuer><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>user@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_RESPONSE_ISSUER_FORMAT[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer Format="urn:oasis:names:tc:SAML:2.0:nameid-format:entity">https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_r1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>JjQpoN31uzvRX2lhFQVyBo5f8i58qBP6XGaJP4Rygdk=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>nSDI0fPne9S2r4ixhxwLmJjdD2OPPV9gWxWhR7fMtnkyRzvVtR3LGoBd6m7YWzmK
5Dy113j/Id3SFzefH/YM1x755KuhEqLQQW31lqaSulDH4DFH5gIjbiIy2TTQiokv
H0fIDNncLrobKjvEqHS8RMFVzRI9f1PZqys632UaG5wdGZ2c3zAF6MAqFi8ehwGg
GrSAO77QXrQiS/hHArQ65N9KWfmCVm0GVxTuysf9mqZMxnKc8kHZuPPD7YUEAAma
k5ZYiNAVpiz3PTTDKB8XIEGAJHXpXua1AjsKO7p7X+3mCqyu6JJiNmbrD3Z+iGtw
r/Gn9GcsicVS4vNQ8XlA5Q==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_ASSERTION_ADVICE[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_a1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>Q47EEhURtdZ0xTcTGL2z/ygUe0hVklCWCj+5Vpt6hWc=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>L32N63ZWTT6ha4bYZNcocw4CV9xMq/El2+8oazxDJFTAeseLFaqaNOjol8ctGIEJ
tt0DrUCnXY5IGCFqcYRdHIFE+UBiiSiVBXoNGWNPm7t0Rly/FJX/lOgx9OmH+WrF
A70YP561ZTEdY8atLDSjX7rRF4UnA5FCvkr6bYSOpCwMPbAAlI3PzECpW+4Z+TUb
hJPp/+WcRP52qwshFQEjj9yvR1idp0oF6SjbaUt6ZyHrVAtQtXqzNngzwkLKy8b+
SvFxA+xIH1CzmHaPI5/DxJc4DUxverDEYOu/4e0T7rQqkOZ4on0mTh4K7teBOGi4
pojgFm2m2pUaqepegrjlKQ==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><saml:Advice><saml:Assertion ID="_advice" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>advice@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></saml:Advice><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>user@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_ASSERTION_BAD_ADVICE[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_a1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>Xnomog5t0WrsYleDFHsWrX/8cprCDdL7BcvK1j/2OsI=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>HUM78fwill3TRu42sR1sZzR50aSYVL9z+I9c++hSeprj0npZ7eQOgOnK0mpceuVO
+kjkiT3RhlWtpSmrMvbwYCZ94BPVgjv+J+Er2Sz6/xb/AN/uFIJ/t5ghwMyutzIt
qx8yDbOnS7oC4yxGVWo9KRduC0vYrmvo4xw5G+/bV+zsLl9XxQiQ+b8JFfmi41MM
TcNGjmGnJr5Zj7AocNMSJ8JUFcrjEI8XspiXM4mf9K2F/M87V6quDAnV16c1mbU3
nSNMQoRs2CGdy5EJX50SmFqqRGs0st0yGPEaNkuiU8NxFBesRNxH1qQ7aM5CxIjb
Q4bsHarR7nr/MqeiN/JnDQ==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><saml:Advice><saml:Assertion ID="_advice" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_advice"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>advice@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></saml:Advice><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>user@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_RESPONSE_EVIL_PREFIX[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_r1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>qwVN9DZ2X7MaqJ6l1dpQRq0go1ZnH3UdzAjTGlxib9c=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>Bstb9C7VMRgxuNB5k9k/hA2wWzaHynGZx9wI1d37Pnc5wynCr3Kn4DPmwvk1g/wY
vO4z8fA/ZFijTETPWnwD6euRSa24uJgiTixtfM9GdigwUjozD/St21oyYgdL4tKx
ZBoCYngRyw2Vo6VTGj86Gsx5V/8X0mQPYeVW9/csMw9pzvS9Hsw3LV41T2Vofpxm
R0mfvd+DKQ9uupUJbYBticff3Yd9B14Wa6yzhFKMyuwH0Vljv5YmWkWLKK/0b+b7
hUNLErA5Uapo8oROE/CHCuM6x5h/Pwwp7jIuXmF5QSE677ueWHxwXDS5tnl3U9Bs
AP+Y7eeMb1T1So5UBHi7Eg==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion xmlns:saml="urn:evil" ID="_e1"><saml:Issuer>x</saml:Issuer>evil</saml:Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_RESPONSE_EVIL_DEFAULT[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_r1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>z2RB6/Ej2kl63Hf/cZeLtNeDAkpy6vo+sk9Wp5LhxHM=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>cUOBh0lI3civZJSpRY2VhK7kG7fAhC0wvMsI/a2Gzl250XCYfUE8GrybiaCzAwBD
0Q1250X39N2+A2STjjSxVeh/1ndiFCp4koNWijuFfFyIbBicWN1pPsZ952mjBpVl
wNJUCAQT74582TFjQ9noLIbKrl1ZOTVf2LNYYYU6GKhTLZqWi5mvzcvlMKLhAwuu
altIoo1GOZsjt+Ju/3k/1yv+WgQcmqBSOTtRAoqkRPddm5RrXlesoWWKR8HlRXRk
Ea41fCoR/bSqkJ0iYtbadcNIP14tYwg3gfp8/0jPOfaGjuBwazir8/I+XdK/vIs8
LQslGyHVzBSC4pFvASSiMQ==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><Assertion xmlns="urn:evil" ID="_e2">evil</Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char SIGNED_RESPONSE_EVIL_NO_NS[] = R"SAMLFIXTURE(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.org/idp</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_r1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>xzx3sXb+XNj7AtQ3Q4qI/woKm6vdSUnSd0hDT0klO/A=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>Dtlno8ealXkO5V5YjftASXD1PcFeFV7EQHeXwf/zuFY6MYOxMyl9VouxTWSQ1o0k
tfiPUmHR3YSmtnAEc90zLNyFFzzPeKby8ImyenRW8JI2+fW8xSxfIzzL11NhyqqA
JvxveCX3ziGHoakm2G2ow9gL16UHPIIx4Egd9NAxnC4gHJ3gwJvoydMq6/RDLqyl
D5uLoiLLMtVu7zFZtWzZYtxYe8N9oAI2Nli+i7MS+/08fuJeOwtxm1wvYHjIr2JM
q55k74HIHgNVN3s7UFMRdVbXHAlKvcrxNhhh7wHxNk0W2u34rK9RY15wX5jHIzab
yMQmHZbSQXxwCkLkWUmlJg==</ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><Assertion ID="_e3">evil</Assertion></samlp:Response>
)SAMLFIXTURE";

inline constexpr char CERTIFICATE[] = R"SAMLFIXTURE(MIIDDzCCAfegAwIBAgIUXxCUqbn6h681em2XPDRNvOmrMkowDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLZml4dHVyZS1pZHAwIBcNMjYxMjE1MTkzNDEzWhgPMjEyNjExMjExOTM0MTNaMBYxFDASBgNVBAMMC2ZpeHR1cmUtaWRwMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwpkj/nwKxBFi14+XSoyYupSpXZOEnHH5U6w/skBZUFjjLpibbfRW+yIDolgRSpSNjuYBTLNE0BWC1fSCPVxrG7kIg7hWE+ROo26t9VLOLliBqtKqOGETtn34Q4+dqFjUuXyCv/vjBDpGBzTx5A10MDnxpVdNXihMmnkP+9YiC0MrkE2JVzbIYgA6Cp+g0Qr3idV/IAZ2DzHoIAT1lMeCrDrMv656jdWXRrKSisGkCeXeBSIVWCUQHE0MUkuLzT3Pk37pS8IjgTSn2ksoKZLiH3aALj7baGOPpcHPQvpvrjg7xDwvlD6GiK6Zlu6rChwocNSMFQ8p6Zv9m3zRJz6kqwIDAQABo1MwUTAdBgNVHQ4EFgQU6qInPnINpSERfg1KcG2XbrisvWkwHwYDVR0jBBgwFoAU6qInPnINpSERfg1KcG2XbrisvWkwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAWDlQmwcmXXbE+azeLIh4s9+zPjXmi4aMh1XgBnR0Wl0RfswCbvUxYuGd6VnG1HKKU1h9ZOQMZTMz5OgRH6XJRBa9BLLabmS+RFa5Yhqez8xbnwgzxAxtmsWzcrpZOlfMp1nAWtHb1VcazMEeM9CT2Tb9/v6t/YRtSbzjG+Y0bw/0bhUUIObj9oJmd71KSRU46bPkY3whUb6lACFTZebXwWhvHs1hck7w8Ui/EkOMCSUDPDfSWAXm3f3Rk98DfdJI+nhMgfbNPqs7MVuo/Zor/R9SEu2vMRgjIW3x9O50krrn81luWTB7o/qtduOdK7QGFi63AlMXdBU9n+XCv1EdTw==)SAMLFIXTURE";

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
        "der_base64": "MIIDDzCCAfegAwIBAgIUXxCUqbn6h681em2XPDRNvOmrMkowDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLZml4dHVyZS1pZHAwIBcNMjYxMjE1MTkzNDEzWhgPMjEyNjExMjExOTM0MTNaMBYxFDASBgNVBAMMC2ZpeHR1cmUtaWRwMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwpkj/nwKxBFi14+XSoyYupSpXZOEnHH5U6w/skBZUFjjLpibbfRW+yIDolgRSpSNjuYBTLNE0BWC1fSCPVxrG7kIg7hWE+ROo26t9VLOLliBqtKqOGETtn34Q4+dqFjUuXyCv/vjBDpGBzTx5A10MDnxpVdNXihMmnkP+9YiC0MrkE2JVzbIYgA6Cp+g0Qr3idV/IAZ2DzHoIAT1lMeCrDrMv656jdWXRrKSisGkCeXeBSIVWCUQHE0MUkuLzT3Pk37pS8IjgTSn2ksoKZLiH3aALj7baGOPpcHPQvpvrjg7xDwvlD6GiK6Zlu6rChwocNSMFQ8p6Zv9m3zRJz6kqwIDAQABo1MwUTAdBgNVHQ4EFgQU6qInPnINpSERfg1KcG2XbrisvWkwHwYDVR0jBBgwFoAU6qInPnINpSERfg1KcG2XbrisvWkwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAWDlQmwcmXXbE+azeLIh4s9+zPjXmi4aMh1XgBnR0Wl0RfswCbvUxYuGd6VnG1HKKU1h9ZOQMZTMz5OgRH6XJRBa9BLLabmS+RFa5Yhqez8xbnwgzxAxtmsWzcrpZOlfMp1nAWtHb1VcazMEeM9CT2Tb9/v6t/YRtSbzjG+Y0bw/0bhUUIObj9oJmd71KSRU46bPkY3whUb6lACFTZebXwWhvHs1hck7w8Ui/EkOMCSUDPDfSWAXm3f3Rk98DfdJI+nhMgfbNPqs7MVuo/Zor/R9SEu2vMRgjIW3x9O50krrn81luWTB7o/qtduOdK7QGFi63AlMXdBU9n+XCv1EdTw=="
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
MIIEvwIBADANBgkqhkiG9w0BAQEFAASCBKkwggSlAgEAAoIBAQDCmSP+fArEEWLX
j5dKjJi6lKldk4SccflTrD+yQFlQWOMumJtt9Fb7IgOiWBFKlI2O5gFMs0TQFYLV
9II9XGsbuQiDuFYT5E6jbq31Us4uWIGq0qo4YRO2ffhDj52oWNS5fIK/++MEOkYH
NPHkDXQwOfGlV01eKEyaeQ/71iILQyuQTYlXNshiADoKn6DRCveJ1X8gBnYPMegg
BPWUx4KsOsy/rnqN1ZdGspKKwaQJ5d4FIhVYJRAcTQxSS4vNPc+TfulLwiOBNKfa
SygpkuIfdoAuPttoY4+lwc9C+m+uODvEPC+UPoaIrpmW7qsKHChw1IwVDynpm/2b
fNEnPqSrAgMBAAECggEAGEdD8t2l+DVVGCDNltr4uRqQEOE1Q9GCclqEregSXJBi
c69NgQfhjD5/ppMHQT9Mc/4lPl0FYlK0up3hW+d6Y4CP2+M1NhEfcIt//6H/oE+h
id7zpsoRzAxmW4OA/35pt+SdaXdzKNVeZErKPRIio1uvVtoQCIXNnN4qzNg38iCN
DkhEUCVGS4ewwWBRcLoonj7prFnMgFZmpR4W5D9TYw9NYrTZOS2DrcnPrIkWv3jk
CDDWEngtDRm3GQ86pQMCGtCYtAyAxVN4+vNRlgQFnS1IgfkAnyTGLb9lEntN4qoG
gLKnMTA9d704+auUCvyiQdqn86dHEApHZqH2FHPqrQKBgQDg+4zeYbINTLwz72vA
Dl1DAio9iPojtG+MqZ4zws9+v5fSTmnuIbS3Y7hx+bMYhfAoFLjNm0A2wmMfT6Lh
s2SbjSSXL/5K74DzS1kjPWBfh6TVxtqvDzLLT+GIB5lhbN50AgVGi9CJ3K1aamYo
jl+svKddqdlO8IeptBGEwem9fwKBgQDdbTbve2jiEbZrO6cB/mnY5gy5cv8VIAKu
wpnKd3ZwFfF45nNvsgDRgZcI3s4aCIDNRxBOib4WaUc8nwXJkyq+luK4B/ibkYWr
z1LPg6cB++77IHG6KLYeWU1ZgTffXuTNw1Y1EodrvfhtL62avveiZwSARGE2Pr9X
NbpU+i0G1QKBgQCRG+4p6N1Mkre4z62xvBIPDDBubBDaQqDIGwa83+OxHqYvsP/F
5duHhTwL1z/ai1jwoRzpED+EkjAYm+a0qF41rf1xvjTH5F5Jjcm6XvXv5687avzV
eHoMhEM016HoIq4AKOV6MOeaY8kzzfiCJAI1iaBxWwGcVqtJm6jI9cFqxQKBgQC8
IiZR9dYYdpo6pDVy8Tn3ywa2rqlixo7g84D90OC1vT8szQj5txEQ8P1l0QDmh6EA
SUfmowv6OLsJG8gsC7l+s+6wFD272Dntz7p5jE9i1S6o+lkGpb6PLKsWyD6zsAnR
dg2SDEs5VPB1vNPRLj5zIvplDTRXhZrHO2Q0/VcyfQKBgQDQ8Netqm+YzL+su8/v
2zJuWlmZukc3wIHlHcmdzgGVmWbRmoZrZAbjdJ58BFSUaFfm9TEjdUp6VbG//gCL
hcj0DOn4KMdl0grrGxnPq5Y7t/aTFcIZOQvFY5I37lus9WIUF7BHf4u3F6VxJ1pf
OPZ3U9jiQa3bttsQVpmAfpYi3g==
-----END PRIVATE KEY-----
)SAMLFIXTURE";

inline constexpr char IDP_METADATA[] = R"SAMLFIXTURE(<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.example.org/idp"><md:Extensions><x:Ignored xmlns:x="urn:example">content that the process ignores</x:Ignored></md:Extensions><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>MIIDDzCCAfegAwIBAgIUXxCUqbn6h681em2XPDRNvOmrMkowDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLZml4dHVyZS1pZHAwIBcNMjYxMjE1MTkzNDEzWhgPMjEyNjExMjExOTM0MTNaMBYxFDASBgNVBAMMC2ZpeHR1cmUtaWRwMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwpkj/nwKxBFi14+XSoyYupSpXZOEnHH5U6w/skBZUFjjLpibbfRW+yIDolgRSpSNjuYBTLNE0BWC1fSCPVxrG7kIg7hWE+ROo26t9VLOLliBqtKqOGETtn34Q4+dqFjUuXyCv/vjBDpGBzTx5A10MDnxpVdNXihMmnkP+9YiC0MrkE2JVzbIYgA6Cp+g0Qr3idV/IAZ2DzHoIAT1lMeCrDrMv656jdWXRrKSisGkCeXeBSIVWCUQHE0MUkuLzT3Pk37pS8IjgTSn2ksoKZLiH3aALj7baGOPpcHPQvpvrjg7xDwvlD6GiK6Zlu6rChwocNSMFQ8p6Zv9m3zRJz6kqwIDAQABo1MwUTAdBgNVHQ4EFgQU6qInPnINpSERfg1KcG2XbrisvWkwHwYDVR0jBBgwFoAU6qInPnINpSERfg1KcG2XbrisvWkwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAWDlQmwcmXXbE+azeLIh4s9+zPjXmi4aMh1XgBnR0Wl0RfswCbvUxYuGd6VnG1HKKU1h9ZOQMZTMz5OgRH6XJRBa9BLLabmS+RFa5Yhqez8xbnwgzxAxtmsWzcrpZOlfMp1nAWtHb1VcazMEeM9CT2Tb9/v6t/YRtSbzjG+Y0bw/0bhUUIObj9oJmd71KSRU46bPkY3whUb6lACFTZebXwWhvHs1hck7w8Ui/EkOMCSUDPDfSWAXm3f3Rk98DfdJI+nhMgfbNPqs7MVuo/Zor/R9SEu2vMRgjIW3x9O50krrn81luWTB7o/qtduOdK7QGFi63AlMXdBU9n+XCv1EdTw==</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.org/slo" ResponseLocation="https://idp.example.org/slo-response"/><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.org/sso"/></md:IDPSSODescriptor><md:Organization><md:OrganizationName xml:lang="en">Example</md:OrganizationName></md:Organization></md:EntityDescriptor>
)SAMLFIXTURE";

inline constexpr char IDP_ENTITY_ID[] = R"SAMLFIXTURE(https://idp.example.org/idp)SAMLFIXTURE";
