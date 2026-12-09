// A fixed known-answer signature vector for `saml-glovebox jsonrpc self-test`. It was made once
// with xmlsec1 and OpenSSL and is public data: a SAML Response with an RSA-SHA256
// exclusive-canonicalization signature, and the certificate of its key. The private key is
// not in the repository. The self-test verifies it with the Fil-C build of libxml2, xmlsec
// and OpenSSL.
#pragma once

inline constexpr char SELFTEST_VECTOR[] = R"VECTOR(<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_selftest" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_selftest"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>OblAGJk6sUMNdXdMH/IMTa8Qj6TfbJDVUnbBeI6FXLM=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>Zmaw5YOR2IOpuiUpZ+AjUDwi3g+0zZFeDlG0YkfMT5/RnTTkIg+qg1E4qgIh01Zf
0n1jgMEVGvDc7A0PeJBX50MaMPkG0RLzYQOjtYoL4RRUJ7p4LFGddTIHXnAWEHvU
4+S56VDtKWfrJBxZM6pKaweBjVkdtkTNkrZ5qWB3eXMf56XMNB6JQJBQr7d22xUN
cj8UA3tP2G8AMyz6yk684m7+nfcBiB8pxqaBmat3y6j0CaOCrlmH/zQzWRfAmYgP
TmJDB7+tNYP2XOYOF38vtpjHt6N+2SjpZobyE0dDu+NLLPEx+QPFOswAqMFZWE1w
ZqPRQm52mFkiIwp1ZRfRbQ==</ds:SignatureValue><ds:KeyInfo><ds:X509Data>
<ds:X509Certificate>MIIDFTCCAf2gAwIBAgIUZvRkee9anM4O/Rpc9EJK2d8UxZMwDQYJKoZIhvcNAQEL
BQAwGjEYMBYGA1UEAwwPc2F0b2phLXNlbGZ0ZXN0MB4XDTI2MTIwMzIyNDkxN1oX
DTM2MTEzMDIyNDkxN1owGjEYMBYGA1UEAwwPc2F0b2phLXNlbGZ0ZXN0MIIBIjAN
BgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuUxWWPM7TP0LveiRaX4WbZB/X2Aa
7vzGN23wIVOWQ9aHGDBcZjpyRV4pEXS3Oml/bbtgXhi+0v7DPnx3oxOFoGY+ZN4o
bMXs6qvaIc49H9yXDNvK59l0SsfTHQHgMb7kQFIZSBixHgLT+iVjvUA8XCtb6i8l
2Csb1kO3jRTrokkxTGAiGUnC883OGvOpvJ+uo6CxpCHuw6FVYv6Nj/k1abdDpTQa
SHOF2wqAO0Did0h4Y3RpwqGEWSglCNjBrllSFTmy/ivg8xNeuSyvjdq5/KpcO844
roZb2UMTcgYHA2Pmn/c+Wipj3uJFibG6XrSqY7SzkVdzNrjD9kW6owWzZwIDAQAB
o1MwUTAdBgNVHQ4EFgQUiUr+HGrLu03fow3hH84VNlDwuHswHwYDVR0jBBgwFoAU
iUr+HGrLu03fow3hH84VNlDwuHswDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0B
AQsFAAOCAQEAJjVeNGNVPNfxNtQOwoVK2hrFDyfsBMhZYWIYvC5Ta4AGq7T9b6dC
oXCFJGj5XGzodpRaYKusxspQm2pvI84ShOz6gVqdRp24GEkzYHgOqqACvVbWm/fs
J56/t41H524lOBK5rjGJh/LbcuX1762oj5JQB8LUdCUKnt3ScemT3mJva4QILHbu
yEZU3L+Twv4s4B4/QvirsLlqJ5yi5EbD0lP2YVuYHTYaUHhDVkq1ixiiqXAWituE
lLZNDIV1DAGqHXmairka+N749xF5iukP2xrqmOVi3SmBufHpOsKyN2VojO+pk6ox
/4inNHfIVGWCVpFwCsQ9f3T2Uk+wylxqeA==
</ds:X509Certificate>
</ds:X509Data></ds:KeyInfo></ds:Signature></samlp:Response>
)VECTOR";

inline constexpr char SELFTEST_CERTIFICATE[] =
    R"CERT(MIIDFTCCAf2gAwIBAgIUZvRkee9anM4O/Rpc9EJK2d8UxZMwDQYJKoZIhvcNAQELBQAwGjEYMBYGA1UEAwwPc2F0b2phLXNlbGZ0ZXN0MB4XDTI2MTIwMzIyNDkxN1oXDTM2MTEzMDIyNDkxN1owGjEYMBYGA1UEAwwPc2F0b2phLXNlbGZ0ZXN0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuUxWWPM7TP0LveiRaX4WbZB/X2Aa7vzGN23wIVOWQ9aHGDBcZjpyRV4pEXS3Oml/bbtgXhi+0v7DPnx3oxOFoGY+ZN4obMXs6qvaIc49H9yXDNvK59l0SsfTHQHgMb7kQFIZSBixHgLT+iVjvUA8XCtb6i8l2Csb1kO3jRTrokkxTGAiGUnC883OGvOpvJ+uo6CxpCHuw6FVYv6Nj/k1abdDpTQaSHOF2wqAO0Did0h4Y3RpwqGEWSglCNjBrllSFTmy/ivg8xNeuSyvjdq5/KpcO844roZb2UMTcgYHA2Pmn/c+Wipj3uJFibG6XrSqY7SzkVdzNrjD9kW6owWzZwIDAQABo1MwUTAdBgNVHQ4EFgQUiUr+HGrLu03fow3hH84VNlDwuHswHwYDVR0jBBgwFoAUiUr+HGrLu03fow3hH84VNlDwuHswDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAJjVeNGNVPNfxNtQOwoVK2hrFDyfsBMhZYWIYvC5Ta4AGq7T9b6dCoXCFJGj5XGzodpRaYKusxspQm2pvI84ShOz6gVqdRp24GEkzYHgOqqACvVbWm/fsJ56/t41H524lOBK5rjGJh/LbcuX1762oj5JQB8LUdCUKnt3ScemT3mJva4QILHbuyEZU3L+Twv4s4B4/QvirsLlqJ5yi5EbD0lP2YVuYHTYaUHhDVkq1ixiiqXAWituElLZNDIV1DAGqHXmairka+N749xF5iukP2xrqmOVi3SmBufHpOsKyN2VojO+pk6ox/4inNHfIVGWCVpFwCsQ9f3T2Uk+wylxqeA==)CERT";
