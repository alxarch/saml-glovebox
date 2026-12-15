// The C++ tests of the descriptor structs, JSON form and XML. They call the functions of
// the executable directly, not through JSON-RPC or the command line.
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "../build.hpp"
#include "../descriptor_model.hpp"
#include "../descriptor_rules.hpp"
#include "../descriptor_xml.hpp"
#include "../json/descriptor.hpp"
#include "../limits.hpp"
#include "../process.hpp"
#include "../profiles/profiles.hpp"
#include "../refusal.hpp"
#include "../xml/xml.hpp"
#include "unit_tests.hpp"

namespace {
inline constexpr char VALID_SP_WEB_SSO_JSON[] = R"DESC({
  "document": "saml-glovebox-descriptor",
  "version": 1,
  "protocol": "saml",
  "conforms_to": [
    "web_sso"
  ],
  "role": "sp",
  "entity_id": "https://sp.example.org/metadata",
  "authn_requests_signed": true,
  "want_assertions_signed": true,
  "keys": [
    {
      "use": "signing_and_encryption",
      "certificate": {
        "source": "inline",
        "der_base64": "MIIDHTCCAgWgAwIBAgIUcLZo49EAtAntaJUcV0FSUUhmQUYwDQYJKoZIhvcNAQELBQAwHjEcMBoGA1UEAwwTc3AtMjAyNi5leGFtcGxlLm9yZzAeFw0yNjEyMDYxOTE4NTNaFw0zNjEyMDMxOTE4NTNaMB4xHDAaBgNVBAMME3NwLTIwMjYuZXhhbXBsZS5vcmcwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCkborBGSZV8ZCv3/Z0xSbPLF1FFSlMGtWiaXQE3tsKD4IQi3qfFnsC8ODk+sUYCIovE5FHf5tylSVu/kiHkBRHIEwdEtHFisnwSiC/iGdavYt1gtNg3M3bPugMnjST/1rGgtEwWXZ0GEoMC+rcOGzqk6KPCWpKhmrxIAsrh0Ywd4oYxfviUNpeItvt8llARw8BOKI32DXDswbSlGvG0X8MJ/JwqqH9Utdy30FgGrvIkKDtMUxdkwbpCY9S0c1CcBl1mkxBvSpbEaCmchPVjMRofbyZ5a8auM+/hrqaGJEcaGa8+IqgxZHsW2CEx5/WdOI3WKIixDUSKVQciab8XxKBAgMBAAGjUzBRMB0GA1UdDgQWBBRRv3qTDRJeId6/OBD5mExu2i7pdDAfBgNVHSMEGDAWgBRRv3qTDRJeId6/OBD5mExu2i7pdDAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQBHjX3XAuefaNUZHkkIbydL61I/E/o1VX/ranQv6JY8qOuk12FwwgoMQjY32aymBOzzIcR47pssVeGcxGqeHe/Rgj6zC5KJrN2YsK0tD/tMEwuqytOUizImk+o+t5Q4UzYyt+E3A9VkZmS6gAgLVRfrqNmTp64pxAKfYJU7kaSTAEnkq0wS3WkkhP4B6l20BIvv8KuvKuN+yZOlCAtp4eDzciYprVEyNgqM2O6/6uzTsHni32MduMeqPONs+NtjKuzg+Si1TFw8H/W8hQKzSJPdlp5ndKtNmUfbiH1YRc6mKAcQCXXL6ijrs20BwwkBwAp2pkBFHiJVoc07rBk5kJdZ"
      }
    }
  ],
  "assertion_consumer_services": {
    "default_index": 0,
    "endpoints": [
      {
        "index": 0,
        "binding": "post",
        "location": "https://sp.example.org/acs"
      },
      {
        "index": 1,
        "binding": "post",
        "location": "https://sp.example.org/acs/2"
      }
    ]
  },
  "single_logout_services": [
    {
      "binding": "redirect",
      "location": "https://sp.example.org/slo"
    },
    {
      "binding": "post",
      "location": "https://sp.example.org/slo",
      "response_location": "https://sp.example.org/slo/done"
    }
  ],
  "name_id_formats": [
    "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
  ],
  "attribute_consuming_services": {
    "default_index": 0,
    "services": [
      {
        "index": 0,
        "names": [
          {
            "lang": "en",
            "text": "Example service"
          }
        ],
        "requested_attributes": [
          {
            "name": "urn:oid:0.9.2342.19200300.100.1.3",
            "name_format": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
            "friendly_name": "mail",
            "is_required": true
          }
        ]
      }
    ]
  },
  "ui_info": {
    "display_names": [
      {
        "lang": "en",
        "text": "Example service"
      },
      {
        "lang": "el",
        "text": "\u03a5\u03c0\u03b7\u03c1\u03b5\u03c3\u03af\u03b1 \u03c0\u03b1\u03c1\u03ac\u03b4\u03b5\u03b9\u03b3\u03bc\u03b1"
      }
    ],
    "descriptions": [
      {
        "lang": "en",
        "text": "A service of Example University."
      }
    ],
    "keywords": [
      {
        "lang": "en",
        "words": [
          "example",
          "research data"
        ]
      }
    ],
    "information_urls": [
      {
        "lang": "en",
        "url": "https://sp.example.org/about"
      }
    ],
    "privacy_statement_urls": [
      {
        "lang": "en",
        "url": "https://sp.example.org/privacy"
      }
    ],
    "logos": [
      {
        "url": "https://sp.example.org/logo.png",
        "width_pixels": 120,
        "height_pixels": 60
      }
    ]
  },
  "discovery_responses": {
    "default_index": 0,
    "endpoints": [
      {
        "index": 0,
        "location": "https://sp.example.org/disco"
      }
    ]
  },
  "role_extensions": [
    {
      "content": "empty",
      "namespace": "urn:example:federation:metadata",
      "name": "ServiceLevel",
      "attributes": {
        "level": "gold",
        "{http://www.w3.org/XML/1998/namespace}lang": "en"
      }
    }
  ],
  "organization": {
    "names": [
      {
        "lang": "en",
        "text": "Example University"
      }
    ],
    "display_names": [
      {
        "lang": "en",
        "text": "Example University"
      }
    ],
    "urls": [
      {
        "lang": "en",
        "url": "https://www.example.org/"
      }
    ]
  },
  "contacts": [
    {
      "type": "technical",
      "given_name": "Operations",
      "email_addresses": [
        "mailto:ops@example.org"
      ]
    }
  ],
  "entity_attributes": [
    {
      "name": "http://macedir.org/entity-category",
      "name_format": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
      "values": [
        {
          "type": "text",
          "text": "http://refeds.org/category/research-and-scholarship"
        }
      ]
    }
  ]
})DESC";
inline constexpr char VALID_IDP_WEB_SSO_JSON[] = R"DESC({
  "document": "saml-glovebox-descriptor",
  "version": 1,
  "protocol": "saml",
  "conforms_to": [
    "web_sso"
  ],
  "role": "idp",
  "entity_id": "https://idp.example.org/metadata",
  "want_authn_requests_signed": false,
  "keys": [
    {
      "use": "signing",
      "certificate": {
        "source": "inline",
        "der_base64": "MIIBxjCCAUygAwIBAgIUe0vHy8almpnrtsQTQZ9DS78fMaUwCgYIKoZIzj0EAwIwGjEYMBYGA1UEAwwPaWRwLmV4YW1wbGUub3JnMB4XDTI2MTIwNjEzMDkxNloXDTM2MTIwMzEzMDkxNlowGjEYMBYGA1UEAwwPaWRwLmV4YW1wbGUub3JnMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE0biPXlD0zNLa1G5IhjkWWecsWLmMZ2Zs7bBQ0vCk6jFy3DV9j1wBkIyRZ+NHTwNERoNK/+OTCMEjLbDUkUbkV9igP3UtVTxvSYOz1x0mlhJ224M92EG1zkI9y9XzpTzOo1MwUTAdBgNVHQ4EFgQUyuHXWvhqCSlZhG5behRY9zPmn0cwHwYDVR0jBBgwFoAUyuHXWvhqCSlZhG5behRY9zPmn0cwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNoADBlAjEA4jzqU7Pmk/nUnTKFm3ZKPtn3/aCC//ZF25G2hY6LqB5Z4Dx2tKGv77LdhEhfRq4qAjAVaMlIpUc9c+Y5rUIm69459VhQyrHBlRlvjFpj3fcS3gTWWfYKeZSIpkhP8VoTrs8="
      }
    }
  ],
  "single_sign_on_services": [
    {
      "binding": "redirect",
      "location": "https://idp.example.org/sso"
    },
    {
      "binding": "post",
      "location": "https://idp.example.org/sso"
    }
  ],
  "single_logout_services": [
    {
      "binding": "redirect",
      "location": "https://idp.example.org/slo"
    }
  ],
  "name_id_formats": [
    "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
    "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
  ],
  "scopes": [
    {
      "match": "literal",
      "value": "example.org"
    },
    {
      "match": "regexp",
      "pattern": "^.+\\.example\\.org$"
    }
  ],
  "ui_info": {
    "display_names": [
      {
        "lang": "en",
        "text": "Example University"
      }
    ],
    "logos": [
      {
        "url": "https://idp.example.org/logo.png",
        "width_pixels": 200,
        "height_pixels": 80,
        "lang": "en"
      }
    ]
  },
  "disco_hints": {
    "ip_hints": [
      "192.0.2.0/24",
      "2001:db8::/32"
    ],
    "domain_hints": [
      "example.org"
    ],
    "geolocation_hints": [
      "geo:37.98,23.73"
    ]
  },
  "organization": {
    "names": [
      {
        "lang": "en",
        "text": "Example University"
      }
    ],
    "display_names": [
      {
        "lang": "en",
        "text": "Example University"
      }
    ],
    "urls": [
      {
        "lang": "en",
        "url": "https://www.example.org/"
      }
    ]
  },
  "contacts": [
    {
      "type": "technical",
      "given_name": "Operations",
      "email_addresses": [
        "mailto:ops@example.org"
      ]
    }
  ],
  "registration": {
    "authority": "https://federation.example.net/",
    "instant": "2024-03-01T09:00:00Z",
    "policies": [
      {
        "lang": "en",
        "url": "https://federation.example.net/policy"
      }
    ]
  }
})DESC";
inline constexpr char VALID_SP_SAML2INT_JSON[] = R"DESC({
  "document": "saml-glovebox-descriptor",
  "version": 1,
  "protocol": "saml",
  "conforms_to": [
    "saml2int"
  ],
  "role": "sp",
  "entity_id": "https://sp.example.org/metadata",
  "authn_requests_signed": true,
  "want_assertions_signed": false,
  "keys": [
    {
      "use": "signing",
      "certificate": {
        "source": "inline",
        "der_base64": "MIIDLTCCAhWgAwIBAgIUYCi9xl+6sKu6SJziU5sqX0JhSSQwDQYJKoZIhvcNAQELBQAwJjEkMCIGA1UEAwwbc3Atc2lnbmluZy0yMDI2LmV4YW1wbGUub3JnMB4XDTI2MTIwNjE5MTg1M1oXDTM2MTIwMzE5MTg1M1owJjEkMCIGA1UEAwwbc3Atc2lnbmluZy0yMDI2LmV4YW1wbGUub3JnMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxozSfa/n1NALQHsPZ8HzcPBrJC8Zk8Xg+ZZeNqlhgstYSfhI3MWtw+UNPOWUmWNM54JKMfWzcfhz+fQidMHamx7yXIiZLlFFmtSp+czMzTQQ2BWeCscV8iRqdpqlDmcqHIVK+IwHs2lpVWqf87IDEqa7Oo1jOo+81byK0oT8i/Zyhy5T3nd5QbSOnhBFLpuCsXT8a5+/WCuuVqOrJGCsE9cpUyRs783DDXhDyNCD0pLbBuDblIo7izaCmq4jfFGGAtIjWkQOE6ssFpI2QfxtWZZNNglhC0+0WXjTxv5MnXctL9VRy+5lsIY7yOzqkOypjUG6rCXhpp6HGegxRkIbKQIDAQABo1MwUTAdBgNVHQ4EFgQURvUoBdjfMCkhUFLy5Jwbi2uD4fowHwYDVR0jBBgwFoAURvUoBdjfMCkhUFLy5Jwbi2uD4fowDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAjWzIaXuHbsz2C8O0dqOLg/wss+0cGxLZN3YwXOpbMQ+0tLioVWnVwgU0ViKWVlgRxFR/oY8wmMHcduxg75dajug5uQstzq+m+jFUshzM7SFVwZ6H7THyFWXbvhqMjQR9b11Yg/7ehki9cHX+VoBIqwKKeyEPHAN4ted3L3kco73fbRLsOrrmpKv59cAuYVnAhzHUuqvaMLdn71qpKalnr6bJXSxXyMzfvP/8BPw47UJEMh8La2Opn5amFU6qfPcRfIM6WyE2PwrAXmjZE4HbZvcFM+Hmh7H0OSDQTeCm4NwfY7EQTG4wJj6BzSCcXGXprxUxOF0n8Kn46Gj4faLnMg=="
      }
    },
    {
      "use": "encryption",
      "certificate": {
        "source": "inline",
        "der_base64": "MIIDMzCCAhugAwIBAgIUZUpgJ/6tjVd8XAsBY69P48/bL0owDQYJKoZIhvcNAQELBQAwKTEnMCUGA1UEAwwec3AtZW5jcnlwdGlvbi0yMDI2LmV4YW1wbGUub3JnMB4XDTI2MTIwNjE5MTg1M1oXDTM2MTIwMzE5MTg1M1owKTEnMCUGA1UEAwwec3AtZW5jcnlwdGlvbi0yMDI2LmV4YW1wbGUub3JnMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAmNN/XmS6D/DxEF63JbrqEFdnYSRJkis5HyXpmDIFBp5kHRgDBibJemT8AA5GWE5v+fM5Vf3TNNkgq8kXNidvFbIR7WIoscvH4DZy95I/cK9mkCEueDKEgc3i/ekjMn2OFnndBJgmeYZAgy9va5N3tQWXvpClBb3Bdv9EbQ7vxrEnHMDdFCnrkzST+CTNT+u9kQBMkDWYSLUtNIVslKU1x0mHWRwrXAQDYthpWzdKVNADn3RY6tUbW/mfGPneemd+E0XfTwzOixWQ+uuHFGyOdhB5UHdfo3bfKUJOW2Yfa+Kf6p7lyGvRQm0pbQUwDR8VLA2uOhTkf86H5iGRh4xCHwIDAQABo1MwUTAdBgNVHQ4EFgQULFHMbTAkV/HQhzDJI9Gsbmg3CRowHwYDVR0jBBgwFoAULFHMbTAkV/HQhzDJI9Gsbmg3CRowDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAeAhIhNF74WaW/h4lZEq1kDrlHQsyJJieaUZD+lKYHPZa9QEVphZx+ELGR1gXxPIsf63E36sEL6IqjaNGSx+WwQJsNEaNS8oua1iFOZ7mojYtBflycV+0E5mfcyanjT8aTvG9R4mz63060HMqfehQ/ZHEIq+6K4ucE+k+4GgoRTdw3vxLpOPA8XAH+BvcQdIgv9ge8k0SjvvHmSeHxWxomdIE8Ry0o27zL67rCZ5NPezQTO9nKWo6pDHsvLBRU11ZmTlE4sXbljLfZ5SigBDXO+lSEkT1i8l2OS5yD9xXFmRpdVQVmd92v3EjSfVdOmioioCflhadUX2JtZm+rsBiSw=="
      },
      "content_encryption_methods": [
        "aes256-gcm",
        "aes128-gcm"
      ],
      "key_transport_methods": [
        "rsa-oaep-mgf1p"
      ]
    }
  ],
  "assertion_consumer_services": {
    "default_index": 1,
    "endpoints": [
      {
        "index": 1,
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
  ],
  "ui_info": {
    "display_names": [
      {
        "lang": "en",
        "text": "Example service"
      }
    ]
  },
  "organization": {
    "names": [
      {
        "lang": "en",
        "text": "Example University"
      }
    ],
    "display_names": [
      {
        "lang": "en",
        "text": "Example University"
      }
    ],
    "urls": [
      {
        "lang": "en",
        "url": "https://www.example.org/"
      }
    ]
  },
  "contacts": [
    {
      "type": "technical",
      "given_name": "Operations",
      "email_addresses": [
        "mailto:ops@example.org"
      ]
    }
  ],
  "algorithm_support": {
    "digest_methods": [
      "sha256"
    ],
    "signing_methods": [
      {
        "method": "rsa-sha256",
        "min_key_bits": 2048
      },
      {
        "method": "ecdsa-sha256"
      }
    ]
  }
})DESC";
inline constexpr char VALID_IDP_SAML2INT_JSON[] = R"DESC({
  "document": "saml-glovebox-descriptor",
  "version": 1,
  "protocol": "saml",
  "conforms_to": [
    "saml2int"
  ],
  "role": "idp",
  "entity_id": "https://idp.example.org/metadata",
  "want_authn_requests_signed": false,
  "keys": [
    {
      "use": "signing",
      "certificate": {
        "source": "inline",
        "der_base64": "MIIDLzCCAhegAwIBAgIUfqKSO34+zETmYfsopt0faHiMaZkwDQYJKoZIhvcNAQELBQAwJzElMCMGA1UEAwwcaWRwLXNpZ25pbmctMjAyNi5leGFtcGxlLm9yZzAeFw0yNjEyMDYxOTE4NTJaFw0zNjEyMDMxOTE4NTJaMCcxJTAjBgNVBAMMHGlkcC1zaWduaW5nLTIwMjYuZXhhbXBsZS5vcmcwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC4LKUdjWsNX0EjJsRoeoB6KurnxaEx4UikqYL0mu2fYh+JEqbQKhDrW4WozTf7kXq2BCZAHBDkmft9iFy5BiR1xGDsj5qHUvhPD5FiEObMr7ZGtqYYqhkVm6+Ivob08aDJ12zJLkYmyzgMPU2JGFVdK56juCfagqNEF+fMWDuDcVFGnjV8s26I0uQh8ruaIpBSu1JTWSH+gnvsA+wmxzqRxZE/G9yUAD3WgW+pMUaC7ayZtNKtk/Ys7eTvVtt3ssCU94/Ek4W7dDsTyAiPO/d/S9Kc0nn1TGN1oMoHnnpidoHFkF3+4UaVQUY91xFJgiq7RKye61megzddsDMlj8q1AgMBAAGjUzBRMB0GA1UdDgQWBBTZNuxox/51dCX0y3M8ZYpAjvWQzTAfBgNVHSMEGDAWgBTZNuxox/51dCX0y3M8ZYpAjvWQzTAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQBoV6P9hYQwN48tn69fSUQaMdu1kqFBkZpergndR6Is6rg4DA8NmpDj49sq9oNCyBxbwiQc1IXHzd4xWhaFjA9kMRq62UVvfwSfXnXPxuwqSQDS3cfMPYvp+0PS9zm/HaU+FCfgwsJq17i02QYbfa6hcGIGO1oJ0NeZ5jvLQkeUIVkp/Pd513qpfzUFeqgnVkWmcnjKcy+LzlJUjFgOvrqsDkSKtL5lKuG/08UAycJ80YHgrgxP+mdowzpB4LbNEiGC/58L1qZrkzP6RRGqzfFb2HPZWZQWUW0UX2CKVIGvr13ZaD2i9/YkVRLj2ypXsppUi0GbiNMOyzmzbouIaPQ6"
      }
    },
    {
      "use": "signing",
      "certificate": {
        "source": "inline",
        "der_base64": "MIIDLzCCAhegAwIBAgIUaIxIfKxifQ4OT4IavISgo3GNtTkwDQYJKoZIhvcNAQELBQAwJzElMCMGA1UEAwwcaWRwLXNpZ25pbmctMjAyNy5leGFtcGxlLm9yZzAeFw0yNjEyMDYxOTE4NTJaFw0zNjEyMDMxOTE4NTJaMCcxJTAjBgNVBAMMHGlkcC1zaWduaW5nLTIwMjcuZXhhbXBsZS5vcmcwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDm4tB0C9uwZ60UFzKkjZ2DMHpv+N/2jjRyIFMAwTWJ8T17iWPehhisrvcWskiynIer1sZ4zNeqP1BIJDJ0pMim+T9FflvQ1PGMzxg651Obo4AFUHIvQSr4LYWRppfeNrtgLFwFJ6Qv/jKPAsvrr8V/SOxVGzoFaxTShPx2+jHPN52C2NuGEXQREi6nNGm3ZDzrT6iQsj8co+TFEmJF25+BRtXezK1IQWygG+Ieul20TxqO11JM2XwlUiiSAAbpvq3FEyco+l8Vq3sRZs3TraRgEfhWEbUXycDPDLgL0iTTvs0G3Yk4c4OcF38yateGbL3SBnhSlVp4os/BbOKbMuB9AgMBAAGjUzBRMB0GA1UdDgQWBBQ4hoQPqHUH5NZTGD06g6m9Ok7ltzAfBgNVHSMEGDAWgBQ4hoQPqHUH5NZTGD06g6m9Ok7ltzAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQBJhkRnpdHpQd9te6XnxLXgZZzi6iDYfKBVWVl97Mx4qKJMKODe06nP0OvJAbPdPwSe4sNaY9iOvJzFsncrprObC2WuaPWp5yTUHYXjldPunPPlLNDNmTTUw8lK8/p3/QUAMuR05sfm2Qs98Da4ZKXssVyIRoyw0lzcEEP6vC5gM0yktozPB3un+GbeHYSpoYkTMC76OwaWayesnW/4+5c8XdPKlWx2/fFqif4Enb5VIjGg2Po+56FjmdJN2LGHmVEtZ1WQ0V9PSRUVap9x8OEviHMuOaiQG85wrLMVtOZltnFanK2QJIzNalANd/+7eiQyOwfPACPKjq45BqRaWOUw"
      }
    }
  ],
  "single_sign_on_services": [
    {
      "binding": "redirect",
      "location": "https://idp.example.org/sso"
    }
  ],
  "single_logout_services": [
    {
      "binding": "redirect",
      "location": "https://idp.example.org/slo"
    },
    {
      "binding": "post",
      "location": "https://idp.example.org/slo"
    }
  ],
  "attributes": [
    {
      "name": "urn:oasis:names:tc:SAML:attribute:subject-id",
      "name_format": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
      "friendly_name": "subject-id"
    },
    {
      "name": "urn:oid:1.3.6.1.4.1.5923.1.1.1.9",
      "name_format": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
      "friendly_name": "eduPersonScopedAffiliation",
      "values": [
        {
          "type": "text",
          "text": "member@example.org"
        }
      ]
    }
  ],
  "scopes": [
    {
      "match": "literal",
      "value": "example.org"
    }
  ],
  "ui_info": {
    "display_names": [
      {
        "lang": "en",
        "text": "Example University"
      }
    ]
  },
  "organization": {
    "names": [
      {
        "lang": "en",
        "text": "Example University"
      }
    ],
    "display_names": [
      {
        "lang": "en",
        "text": "Example University"
      }
    ],
    "urls": [
      {
        "lang": "en",
        "url": "https://www.example.org/"
      }
    ]
  },
  "contacts": [
    {
      "type": "technical",
      "given_name": "Operations",
      "email_addresses": [
        "mailto:ops@example.org"
      ]
    }
  ],
  "entity_attributes": [
    {
      "name": "urn:oasis:names:tc:SAML:attribute:assurance-certification",
      "name_format": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
      "values": [
        {
          "type": "text",
          "text": "https://refeds.org/sirtfi"
        }
      ]
    }
  ]
})DESC";
inline constexpr char VALID_SP_EIDAS_JSON[] = R"DESC({
  "document": "saml-glovebox-descriptor",
  "version": 1,
  "protocol": "saml",
  "conforms_to": [
    "eidas"
  ],
  "role": "sp",
  "entity_id": "https://connector.example.eu/metadata",
  "authn_requests_signed": true,
  "want_assertions_signed": true,
  "keys": [
    {
      "use": "signing",
      "certificate": {
        "source": "inline",
        "der_base64": "MIIEOzCCAqOgAwIBAgIUYWshl13ZU7onGoVq9QLgDF0ZPeowDQYJKoZIhvcNAQELBQAwLTErMCkGA1UEAwwiY29ubmVjdG9yLXNpZ25pbmctMjAyNi5leGFtcGxlLm9yZzAeFw0yNjEyMDYxOTE4NTJaFw0zNjEyMDMxOTE4NTJaMC0xKzApBgNVBAMMImNvbm5lY3Rvci1zaWduaW5nLTIwMjYuZXhhbXBsZS5vcmcwggGiMA0GCSqGSIb3DQEBAQUAA4IBjwAwggGKAoIBgQDM6RhMnvO0yX/ceJhL6WWcKBCURqOw9XY+3lOJk5aZaimOx1vd2oYyxp8BdfFM28J2Bjk4nHK5KNdkuA54YyX09n3MtbM2e5G8FLqQvhp6FGTpMV7SpX8U8CYfejEwxKHFf7xdqJ27aljsS+y0uEAjStBNl+8JFaoTqCBjDs+gWjebnZ1a8erj4uJ0ZRmCBp/k2+BJNdtZC+lTlI8VLD5dV15hYZy2P2swnrRXPYeDoLovfwN5uAmPYfHLjT888muw7uKIk2ryzoSAbBBhYx71JPh2Uvxi+D0RSMHvpIwIq/mo9lloSKC2ajKt3HRsMYg+dD9Uj3Sum7Qn90VBspeSv0B7QKOG/883pPDhBctSc/w+mfHsiP5UTMb5Kg4VpAtgURMIUZ8gqZ/JAUWptpzeU1hIgkY2hvsmp+AqZtrLc2paW1U0kinJdGqP63DlOyzv4x4Q6buekeLILLJSU+2lylwH4bAQet5yC1uputogiOQjRh0BlrhPxq3B8CY7VisCAwEAAaNTMFEwHQYDVR0OBBYEFCHAaQzeuQfciTdMOdlaNGVpqKMmMB8GA1UdIwQYMBaAFCHAaQzeuQfciTdMOdlaNGVpqKMmMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggGBAMXitCoyay/Hi80qZ1bBkXQB7zo0NxzLdIaKDriHlf78gycCzntdAYNL/ehFXKSXY8hPTY+6h67HRhTg+NjLm/4fw635yGjIKh0xzC7qfic3Gga2ewxiLcn8fgV8yTRYubXaLDnC9uQnjFDTqPrujX3Qqn5oI8M6mlOidbZHkWtb7tKwat/bjuWTsj9Hv2Zb8q5LINBnP10Kv08sTDdQ+SelfbHHjU/hWGQweQAe+IeIfTBUJvH9foObvv38kulmPlYcd5X5PUnmdXRB0elhqEiy1MTM9sqix6Z88WzebRbvR5qVVlPzBVq/r3l9TlgnKGxqiJ+x6zWDkLqMvc0ZEI/fE+UiRIyuap1MG4DtsIPf5l+ENfljdHGJZXbZB/oTjqGVmX+rni5GLhufMg8/C68s6F9NTIQaSbU2PL2g6GVtH9QX9mDwNcEmKZipN7lyHwLSORm76W2QLogNIuvck5QUC4TEbRWi1sAXOghtFRfT+NuPqk9psEhNvPvFo5kbUg=="
      }
    },
    {
      "use": "encryption",
      "certificate": {
        "source": "inline",
        "der_base64": "MIIEQTCCAqmgAwIBAgIULaAIxO/w3RcsBJvquBXaVq6b2oowDQYJKoZIhvcNAQELBQAwMDEuMCwGA1UEAwwlY29ubmVjdG9yLWVuY3J5cHRpb24tMjAyNi5leGFtcGxlLm9yZzAeFw0yNjEyMDYxOTE4NTJaFw0zNjEyMDMxOTE4NTJaMDAxLjAsBgNVBAMMJWNvbm5lY3Rvci1lbmNyeXB0aW9uLTIwMjYuZXhhbXBsZS5vcmcwggGiMA0GCSqGSIb3DQEBAQUAA4IBjwAwggGKAoIBgQDCvX8hswYf3SvbMZtWG1kp+Rh+1Fr0Ra16tNZoNkODunBM1kf7YXuuJ1EcG0f1MHkUrcOM7fvuuEMXZeCxAfck7+SCjOdgqPT73b4A8zqWjDQ8O5Gn0xhFzXwtLcUruUHqzVYLrYcBPijec0CEdFgA9V5xv60cz8ezKxrIYGm7r4l9QTW2TaF38cYFRCF42SxIIil5REarsFjFyR64xmli3NIumLp1pmgoH5+ZESmNKerzMKvmfKVulJR7SD+SEKJ/Ls185/qzfQB9HtcRQgT0tFq5WV+iG5FZ0OBVBoJKvofGvtUTY9LrqMawxjAnQhpFCrNYyPfYr/M1J5/ju+uOT5fohJTkQ5HX43TTMwQN0rGQ15zK8kJMhbMRShAfeS0mFgKZA2q7FIbt/WaL+HNXJeZhyRJKpLcUi4xvftuLW/clqtCYzG2HDlRBTV+/e7NK4n2O4gXhB52HYGmj8AVULPpQdYAZn3O1hMSvqSr3hlP9THu+1mkO7ii0/cB+z6kCAwEAAaNTMFEwHQYDVR0OBBYEFNwRBmhgIK8FAKgN5coQQJ1vOt6JMB8GA1UdIwQYMBaAFNwRBmhgIK8FAKgN5coQQJ1vOt6JMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggGBAIoyuqeDA1mDkN95mrUEp2jDH3VUeW75k4VMsL5G7WGhyaq63pnyV9Qcb0jemq/6fmaXWJDuXQ1Vr+P0zt5mfrSp7cWmhzsnlwDpz5ouS+vhJ9KGHyDLPZt9FNBFol1nu0KPdPdMoUG7P0mvCqRKkVdsYaTw5PK1uKuHhoNiGkGsq3EWAYrKtEXwK51xzcE7Cvt9UAaz+wAcSvBGMQlEmDkqcZs8imtU22nR/YgeziViorUubHOxYb8hrkBZ+jxLCXw/UUo29gzJOZnyZdm0+LzZbpcMiPUbXC27yw1ln8DoL6/GViY1PRYOg8VJJfWkevxLhwDGM0Dz+c5lNwzLIylo2LMDcHENbNNy5wUJi7Ex3tMIF/KqeB35U0A1paCPyUiRlv2JkLjhcHMWRal1SiMnCFF4wfuXnr3aS1mCD3fCF78Y//ZWQZSn+MChnvSalmrkQDZUg3+QFC+myYwBv/pR0ioerE6bdJeZtUWufyCWoUvhJ3UT49DvVEf4eglP7w=="
      },
      "content_encryption_methods": [
        "aes256-gcm",
        "aes128-gcm"
      ],
      "key_transport_methods": [
        "rsa-oaep-sha256"
      ]
    }
  ],
  "assertion_consumer_services": {
    "default_index": 0,
    "endpoints": [
      {
        "index": 0,
        "binding": "post",
        "location": "https://connector.example.eu/acs"
      }
    ]
  },
  "eidas": {
    "node_country": "SE",
    "sp_type": "public"
  },
  "organization": {
    "names": [
      {
        "lang": "en",
        "text": "Example eIDAS Node"
      }
    ],
    "display_names": [
      {
        "lang": "en",
        "text": "Example eIDAS Node"
      }
    ],
    "urls": [
      {
        "lang": "en",
        "url": "https://node.example.eu/"
      }
    ]
  },
  "contacts": [
    {
      "type": "technical",
      "email_addresses": [
        "mailto:ops@example.eu"
      ]
    },
    {
      "type": "support",
      "company": "Example Agency",
      "email_addresses": [
        "mailto:support@example.eu"
      ],
      "telephone_numbers": [
        "+46 8 123 456"
      ]
    }
  ],
  "algorithm_support": {
    "digest_methods": [
      "sha512",
      "sha384",
      "sha256"
    ],
    "signing_methods": [
      {
        "method": "rsa-pss-sha256",
        "min_key_bits": 3072
      },
      {
        "method": "ecdsa-sha384",
        "min_key_bits": 384,
        "max_key_bits": 521
      }
    ]
  }
})DESC";
inline constexpr char VALID_IDP_EIDAS_JSON[] = R"DESC({
  "document": "saml-glovebox-descriptor",
  "version": 1,
  "protocol": "saml",
  "conforms_to": [
    "eidas"
  ],
  "role": "idp",
  "entity_id": "https://service.example.eu/metadata",
  "want_authn_requests_signed": true,
  "keys": [
    {
      "use": "signing",
      "certificate": {
        "source": "inline",
        "der_base64": "MIIENzCCAp+gAwIBAgIUGDkGKXrf2JReC8eAJQZIFMKSF2swDQYJKoZIhvcNAQELBQAwKzEpMCcGA1UEAwwgc2VydmljZS1zaWduaW5nLTIwMjYuZXhhbXBsZS5vcmcwHhcNMjYxMjA2MTkxODUzWhcNMzYxMjAzMTkxODUzWjArMSkwJwYDVQQDDCBzZXJ2aWNlLXNpZ25pbmctMjAyNi5leGFtcGxlLm9yZzCCAaIwDQYJKoZIhvcNAQEBBQADggGPADCCAYoCggGBAJjufVbpBYxiRodWjWDuNs+61JqR/3AOaSHgC9gI6hBclSIKFFBVoBn2c6RZVgr+xhsgRm5opY07Oo4AdhlUVUp8P+cvbtSpkvV6Ko5hDIrW0BncTcotxuOWlVHeMme6iwKME1QuscKk4SXfH6LujBjmmftEWNNUrbL0eDA8KXL8qe63S+fZWljRu3dmLxQcpUY7k60f/+9iKr8n1oTrDtn5fdmJIJGuOnzJBZRUPQtTMQBifG1qq0LPzIJCx2wi6lwhz5ajq41KjhUOL+CsWx7gfJgNEv5AimY+8X20Y8zpUR9znSyp1+0yVc2cw0649urFR2T28fSKJol+z6+owKfCadssKBKdGnrfLqdCXYWwNv9MC5DVDEh5JtvjNu/u+4ULVq3Rs5A7ipXRLRTtiNHUuLlE8h/kr76EAXEXttKMmM2EKHWkepn03duTr/ErpE3fIeJwOXto5i4ozMNqNLKiLjb/arJdG7XlokXT978MYDdUHze1IMfECZAX+J+CkwIDAQABo1MwUTAdBgNVHQ4EFgQUTiubTZKATqrLeRpwmBxoKT2eFSgwHwYDVR0jBBgwFoAUTiubTZKATqrLeRpwmBxoKT2eFSgwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAYEAj1JDueJvl+49maqlPqp4StyYi688+trCeanh/14dT6X5xRloRG7YBu9PKRc8+th3Xhf668zzUHSF/uoLV/1ym5Pp3bpFeOwIzGFHwTTxSnieiWNlInzpPIDeAz5i1srkEg9ah7sX3XKnpMs2c86wrGjCYI3BxgBdEdc6Q93ltYkkPxKOHEsSlvJWhZPoUA+kU5RhRXDXcZOMJhVjHAU2DwMJNbgps1LLHh2w2J5csabKwbe/mw9gCE22HpDXTBLxaeVMCiNhLRGKCXbgaoRELxyJDXUTBjyqb727S5bJ4p1rXN37GdvKk6wWgvBrUBs9Zp8u5j04FOrSsLcoMonkRDnutWaH6QBbKR9q3so7pwoAoZl43qoSnamtcsY9oNYWH7EJhBbAbkQh+gv33sUkCJec0lCpi6Ov7kBnBbuUp3r0wpIV0HOVuZBj/Xrp0wPbidh055vc/ZX1cftfVlJdmarP/I6Bg5XxqZNSPW42RZnZgOBqt3ZLqg1/vrxZrBTL"
      }
    }
  ],
  "single_sign_on_services": [
    {
      "binding": "redirect",
      "location": "https://service.example.eu/sso"
    },
    {
      "binding": "post",
      "location": "https://service.example.eu/sso"
    }
  ],
  "attributes": [
    {
      "name": "http://eidas.europa.eu/attributes/naturalperson/PersonIdentifier",
      "name_format": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
      "friendly_name": "PersonIdentifier"
    },
    {
      "name": "http://eidas.europa.eu/attributes/naturalperson/CurrentFamilyName",
      "name_format": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
      "friendly_name": "FamilyName"
    }
  ],
  "eidas": {
    "node_country": "SE"
  },
  "organization": {
    "names": [
      {
        "lang": "en",
        "text": "Example eIDAS Node"
      }
    ],
    "display_names": [
      {
        "lang": "en",
        "text": "Example eIDAS Node"
      }
    ],
    "urls": [
      {
        "lang": "en",
        "url": "https://node.example.eu/"
      }
    ]
  },
  "contacts": [
    {
      "type": "technical",
      "email_addresses": [
        "mailto:ops@example.eu"
      ]
    }
  ],
  "entity_attributes": [
    {
      "name": "urn:oasis:names:tc:SAML:attribute:assurance-certification",
      "name_format": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
      "values": [
        {
          "type": "text",
          "text": "http://eidas.europa.eu/LoA/high"
        }
      ]
    },
    {
      "name": "http://eidas.europa.eu/entity-attributes/protocol-version",
      "name_format": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
      "values": [
        {
          "type": "typed_text",
          "xsi_type": {
            "namespace": "http://www.w3.org/2001/XMLSchema",
            "name": "string"
          },
          "text": "1.4"
        }
      ]
    },
    {
      "name": "http://eidas.europa.eu/entity-attributes/supported-encryption-algorithms",
      "name_format": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
      "values": [
        {
          "type": "typed_text",
          "xsi_type": {
            "namespace": "http://www.w3.org/2001/XMLSchema",
            "name": "string"
          },
          "text": "http://www.w3.org/2009/xmlenc11#aes256-gcm"
        },
        {
          "type": "typed_text",
          "xsi_type": {
            "namespace": "http://www.w3.org/2001/XMLSchema",
            "name": "string"
          },
          "text": "http://www.w3.org/2009/xmlenc11#aes128-gcm"
        }
      ]
    }
  ],
  "algorithm_support": {
    "digest_methods": [
      "sha512",
      "sha384",
      "sha256"
    ],
    "signing_methods": [
      {
        "method": "rsa-pss-sha256",
        "min_key_bits": 3072
      },
      {
        "method": "ecdsa-sha384",
        "min_key_bits": 384,
        "max_key_bits": 521
      }
    ]
  }
})DESC";
inline constexpr char VALID_SP_SAML2INT_EIDAS_JSON[] = R"DESC({
  "document": "saml-glovebox-descriptor",
  "version": 1,
  "protocol": "saml",
  "conforms_to": [
    "saml2int",
    "eidas"
  ],
  "role": "sp",
  "entity_id": "https://sp.example.eu/metadata",
  "authn_requests_signed": true,
  "want_assertions_signed": true,
  "keys": [
    {
      "use": "signing",
      "certificate": {
        "source": "inline",
        "der_base64": "MIIB6DCCAW6gAwIBAgIUC+pFvYOKU35JmRbb0IhHBfC3tuAwCgYIKoZIzj0EAwIwKzEpMCcGA1UEAwwgc3Atc2lnbmluZy1wMzg0LTIwMjYuZXhhbXBsZS5vcmcwHhcNMjYxMjA2MTkxODUzWhcNMzYxMjAzMTkxODUzWjArMSkwJwYDVQQDDCBzcC1zaWduaW5nLXAzODQtMjAyNi5leGFtcGxlLm9yZzB2MBAGByqGSM49AgEGBSuBBAAiA2IABEnzwxA0Jy9Ao0k5MZtnR0UvrLRZLCFUa8dwL0FiEoH4JoR9Y+6X3zoywIuBX34leYBLLbmV8BDxipTCRnYcGG9REihQcBUcNAcdcaB21qxOgW+kOzF6A+WYzZQSuxdGXaNTMFEwHQYDVR0OBBYEFPSIpLqVGWVbT/E0QYaVhXsFquZCMB8GA1UdIwQYMBaAFPSIpLqVGWVbT/E0QYaVhXsFquZCMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDaAAwZQIwPsuXcHm/gLR2s3YgfE1svAtVzfKcGr5L7/iEpVPnXyWBLpjEEmymPZqb8oJiMJKlAjEAqLBCURjk7SM1R567KPin5idYD1LJ8m+L1U1i+mDS3NORm0Wcn/WSnmWfwkSaF6SX"
      }
    },
    {
      "use": "encryption",
      "certificate": {
        "source": "inline",
        "der_base64": "MIIEQzCCAqugAwIBAgIUE8IDFqGu/w42YrHkTrlPpIEA0X0wDQYJKoZIhvcNAQELBQAwMTEvMC0GA1UEAwwmc3AtZW5jcnlwdGlvbi1yc2EzMDcyLTIwMjYuZXhhbXBsZS5vcmcwHhcNMjYxMjA2MTkxODUzWhcNMzYxMjAzMTkxODUzWjAxMS8wLQYDVQQDDCZzcC1lbmNyeXB0aW9uLXJzYTMwNzItMjAyNi5leGFtcGxlLm9yZzCCAaIwDQYJKoZIhvcNAQEBBQADggGPADCCAYoCggGBALaJ1UqtFirdMvAiA8Y6DBMVx0LxZffTdsJVhJC/PUftMfFmpURHuy2tlNLfrlmFvM3x6lLmz72M9WIFC4jpffL9uO2+XYKfVhxgrz+n/YLs0NAK88EjxtDhATkzQ64um+ORfRWXT1UdhdCfVHdOnDzMn9u2qZau01zdo2Mc7XxKUfjm1oKpMADs0chCQTMXKzbu079p22NF3F0QbcNPS52al3d7Uh/UuzwXODx31j4UrHjpLGZhWxCyjKjWMkqgU2pzBOvBYnWifaaXCmVZ94O+mHPaWborVX7Bp9zVDFSFwE8Jj6qcczqrUdPmLxJVQm4LALPgANke4GZ/oKUztFJUmrA2W9+jQpkspSa1HObRW4FUgAfwxZ4i3MHbmZp4wQj8PNrIpAc4iqQV+6LDgRw+6FKC9twfI1cm5w6ZRM+ogGt3RtWMntld0ejFeL3tZ0L5cevnTFh4dnTY1xR2OC7I1YPtmWt2epuFMxaAXbKdcBVdAY7wWKOknykdWyuY8QIDAQABo1MwUTAdBgNVHQ4EFgQUq4XMbJCCfDrxtnzEVg1qmy9K428wHwYDVR0jBBgwFoAUq4XMbJCCfDrxtnzEVg1qmy9K428wDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAYEApM/YaXyRhfaunClD0/1DHMzbkhp81sK25puK02WX2JS8+1+PgHUmJvPg7+aMHo/sB2uJHWCpTCaR3/2xONx4KOnRAX1qiEtZTfZZvJ+xHE4s978ffIQ7Axvs2KOzHScvdqPB6cXH5dSbhU3ge3fPDAZYBmTV6c7WTV2kcI0jPfC4bCksYqIeu3Dgw7nlIC7/IGNK5J30AZ5A6sfaHARHe1Hw8BdoOYi7L087MyX5lJqFa0ddk3ADDxDZlwhFEUhkvYYGTqNn5yU6Qil5y2tNyp9LSoIFIGRYpdaB3jsWMAlNfcenEEsEAyG0DCtOonKBxtoUslYwVvbzkwBixZJqk7UPGi98iEBI7qkQUa8bHSq8+Wz6sVDXqeHjiwQMaNTQchYbpxEm9jCoJ/4wagi0PUVj3MwpapaouMtmqKLB2pNcuNQ66WvkofVdX3eqcg34rzvUXWJfbm9xK9ExRK0giF4UdkexRe+mVs4bsP6SpxFt+tjt+t8n/KC+o+SyGpyN"
      },
      "content_encryption_methods": [
        "aes256-gcm",
        "aes128-gcm"
      ],
      "key_transport_methods": [
        "rsa-oaep-sha256"
      ]
    }
  ],
  "assertion_consumer_services": {
    "default_index": 0,
    "endpoints": [
      {
        "index": 0,
        "binding": "post",
        "location": "https://sp.example.eu/acs"
      }
    ]
  },
  "single_logout_services": [
    {
      "binding": "redirect",
      "location": "https://sp.example.eu/slo"
    }
  ],
  "ui_info": {
    "display_names": [
      {
        "lang": "en",
        "text": "Example service"
      }
    ]
  },
  "eidas": {
    "node_country": "SE",
    "sp_type": "public"
  },
  "organization": {
    "names": [
      {
        "lang": "en",
        "text": "Example eIDAS Node"
      }
    ],
    "display_names": [
      {
        "lang": "en",
        "text": "Example eIDAS Node"
      }
    ],
    "urls": [
      {
        "lang": "en",
        "url": "https://node.example.eu/"
      }
    ]
  },
  "contacts": [
    {
      "type": "technical",
      "email_addresses": [
        "mailto:ops@example.eu"
      ]
    }
  ],
  "algorithm_support": {
    "digest_methods": [
      "sha256"
    ],
    "signing_methods": [
      {
        "method": "ecdsa-sha256",
        "min_key_bits": 384
      }
    ]
  }
})DESC";
inline constexpr char VALID_IDP_SAML2INT_EIDAS_JSON[] = R"DESC({
  "document": "saml-glovebox-descriptor",
  "version": 1,
  "protocol": "saml",
  "conforms_to": [
    "saml2int",
    "eidas"
  ],
  "role": "idp",
  "entity_id": "https://idp.example.eu/metadata",
  "want_authn_requests_signed": true,
  "keys": [
    {
      "use": "signing",
      "certificate": {
        "source": "inline",
        "der_base64": "MIIB6jCCAXCgAwIBAgIUWfQkwWLKy6wbQ3e5DyRAIoiKgfQwCgYIKoZIzj0EAwIwLDEqMCgGA1UEAwwhaWRwLXNpZ25pbmctcDM4NC0yMDI2LmV4YW1wbGUub3JnMB4XDTI2MTIwNjE5MTg1MloXDTM2MTIwMzE5MTg1MlowLDEqMCgGA1UEAwwhaWRwLXNpZ25pbmctcDM4NC0yMDI2LmV4YW1wbGUub3JnMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEfbJwCG8pHEyYsoXxFV2Eao7IBoMhwRgoLYrroOgibdMi115xTM7fyEK0FLy4g4h436c8XsTiCFmDsWCXoMyryr62FDeUp3V4OwYP71k8/Df6x+d/E6i77Luk7TE0iYcMo1MwUTAdBgNVHQ4EFgQUwHqOmJasAGtIhdaLdcWDy+RPtYMwHwYDVR0jBBgwFoAUwHqOmJasAGtIhdaLdcWDy+RPtYMwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNoADBlAjEA6Rob8RVGgOJvBomG1hUFoTkwbs3S8UWhEQh5lRoPmXYQ02yJpcwf20cG+ZMzeWTRAjB0MKJ5cUMsCyM2FnwYa/ZkIiIGIpc1axrB1Xh/QhrldssiPl2f7X0koY6JnkRybi0="
      }
    }
  ],
  "single_sign_on_services": [
    {
      "binding": "redirect",
      "location": "https://idp.example.eu/sso"
    }
  ],
  "single_logout_services": [
    {
      "binding": "redirect",
      "location": "https://idp.example.eu/slo"
    }
  ],
  "scopes": [
    {
      "match": "literal",
      "value": "example.eu"
    }
  ],
  "ui_info": {
    "display_names": [
      {
        "lang": "en",
        "text": "Example identity provider"
      }
    ]
  },
  "eidas": {
    "node_country": "SE"
  },
  "organization": {
    "names": [
      {
        "lang": "en",
        "text": "Example eIDAS Node"
      }
    ],
    "display_names": [
      {
        "lang": "en",
        "text": "Example eIDAS Node"
      }
    ],
    "urls": [
      {
        "lang": "en",
        "url": "https://node.example.eu/"
      }
    ]
  },
  "contacts": [
    {
      "type": "technical",
      "email_addresses": [
        "mailto:ops@example.eu"
      ]
    }
  ],
  "entity_attributes": [
    {
      "name": "http://eidas.europa.eu/entity-attributes/supported-encryption-algorithms",
      "name_format": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
      "values": [
        {
          "type": "typed_text",
          "xsi_type": {
            "namespace": "http://www.w3.org/2001/XMLSchema",
            "name": "string"
          },
          "text": "http://www.w3.org/2009/xmlenc11#aes256-gcm"
        },
        {
          "type": "typed_text",
          "xsi_type": {
            "namespace": "http://www.w3.org/2001/XMLSchema",
            "name": "string"
          },
          "text": "http://www.w3.org/2009/xmlenc11#aes128-gcm"
        }
      ]
    }
  ],
  "algorithm_support": {
    "digest_methods": [
      "sha256"
    ],
    "signing_methods": [
      {
        "method": "ecdsa-sha256",
        "min_key_bits": 384
      }
    ]
  }
})DESC";
inline constexpr char ROUNDTRIP_SP_ALL_MEMBERS_JSON[] = R"DESC({
  "document": "saml-glovebox-descriptor",
  "version": 1,
  "protocol": "saml",
  "conforms_to": [
    "web_sso"
  ],
  "role": "sp",
  "entity_id": "https://sp.example.org/metadata",
  "authn_requests_signed": true,
  "want_assertions_signed": true,
  "keys": [
    {
      "use": "signing_and_encryption",
      "certificate": {
        "source": "inline",
        "der_base64": "MIIDHTCCAgWgAwIBAgIUcLZo49EAtAntaJUcV0FSUUhmQUYwDQYJKoZIhvcNAQELBQAwHjEcMBoGA1UEAwwTc3AtMjAyNi5leGFtcGxlLm9yZzAeFw0yNjEyMDYxOTE4NTNaFw0zNjEyMDMxOTE4NTNaMB4xHDAaBgNVBAMME3NwLTIwMjYuZXhhbXBsZS5vcmcwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCkborBGSZV8ZCv3/Z0xSbPLF1FFSlMGtWiaXQE3tsKD4IQi3qfFnsC8ODk+sUYCIovE5FHf5tylSVu/kiHkBRHIEwdEtHFisnwSiC/iGdavYt1gtNg3M3bPugMnjST/1rGgtEwWXZ0GEoMC+rcOGzqk6KPCWpKhmrxIAsrh0Ywd4oYxfviUNpeItvt8llARw8BOKI32DXDswbSlGvG0X8MJ/JwqqH9Utdy30FgGrvIkKDtMUxdkwbpCY9S0c1CcBl1mkxBvSpbEaCmchPVjMRofbyZ5a8auM+/hrqaGJEcaGa8+IqgxZHsW2CEx5/WdOI3WKIixDUSKVQciab8XxKBAgMBAAGjUzBRMB0GA1UdDgQWBBRRv3qTDRJeId6/OBD5mExu2i7pdDAfBgNVHSMEGDAWgBRRv3qTDRJeId6/OBD5mExu2i7pdDAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQBHjX3XAuefaNUZHkkIbydL61I/E/o1VX/ranQv6JY8qOuk12FwwgoMQjY32aymBOzzIcR47pssVeGcxGqeHe/Rgj6zC5KJrN2YsK0tD/tMEwuqytOUizImk+o+t5Q4UzYyt+E3A9VkZmS6gAgLVRfrqNmTp64pxAKfYJU7kaSTAEnkq0wS3WkkhP4B6l20BIvv8KuvKuN+yZOlCAtp4eDzciYprVEyNgqM2O6/6uzTsHni32MduMeqPONs+NtjKuzg+Si1TFw8H/W8hQKzSJPdlp5ndKtNmUfbiH1YRc6mKAcQCXXL6ijrs20BwwkBwAp2pkBFHiJVoc07rBk5kJdZ"
      }
    }
  ],
  "assertion_consumer_services": {
    "default_index": 0,
    "endpoints": [
      {
        "index": 0,
        "binding": "post",
        "location": "https://sp.example.org/acs"
      },
      {
        "index": 1,
        "binding": "post",
        "location": "https://sp.example.org/acs/2"
      }
    ]
  },
  "single_logout_services": [
    {
      "binding": "redirect",
      "location": "https://sp.example.org/slo"
    },
    {
      "binding": "post",
      "location": "https://sp.example.org/slo",
      "response_location": "https://sp.example.org/slo/done"
    }
  ],
  "name_id_formats": [
    "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
  ],
  "attribute_consuming_services": {
    "default_index": 0,
    "services": [
      {
        "index": 0,
        "names": [
          {
            "lang": "en",
            "text": "Example service"
          }
        ],
        "requested_attributes": [
          {
            "name": "urn:oid:0.9.2342.19200300.100.1.3",
            "name_format": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
            "friendly_name": "mail",
            "is_required": true
          }
        ]
      }
    ]
  },
  "ui_info": {
    "display_names": [
      {
        "lang": "en",
        "text": "Example service"
      },
      {
        "lang": "el",
        "text": "\u03a5\u03c0\u03b7\u03c1\u03b5\u03c3\u03af\u03b1 \u03c0\u03b1\u03c1\u03ac\u03b4\u03b5\u03b9\u03b3\u03bc\u03b1"
      }
    ],
    "descriptions": [
      {
        "lang": "en",
        "text": "A service of Example University."
      }
    ],
    "keywords": [
      {
        "lang": "en",
        "words": [
          "example",
          "research data"
        ]
      }
    ],
    "information_urls": [
      {
        "lang": "en",
        "url": "https://sp.example.org/about"
      }
    ],
    "privacy_statement_urls": [
      {
        "lang": "en",
        "url": "https://sp.example.org/privacy"
      }
    ],
    "logos": [
      {
        "url": "https://sp.example.org/logo.png",
        "width_pixels": 120,
        "height_pixels": 60
      }
    ]
  },
  "discovery_responses": {
    "default_index": 0,
    "endpoints": [
      {
        "index": 0,
        "location": "https://sp.example.org/disco"
      }
    ]
  },
  "role_extensions": [
    {
      "content": "empty",
      "namespace": "https://extension.example.org/ns",
      "name": "Flag"
    },
    {
      "content": "empty",
      "namespace": "https://extension.example.org/ns",
      "name": "FlagWithAttributes",
      "attributes": {
        "level": "1",
        "{http://www.w3.org/XML/1998/namespace}lang": "en",
        "{https://extension.example.org/other}kind": "a b"
      }
    },
    {
      "content": "text",
      "namespace": "https://extension.example.org/ns",
      "name": "Note",
      "text": "level 1 text"
    },
    {
      "content": "text",
      "namespace": "https://extension.example.org/ns",
      "name": "NoteWithAttributes",
      "attributes": {
        "kind": "x"
      },
      "text": " text with spaces "
    },
    {
      "content": "elements",
      "namespace": "https://extension.example.org/ns",
      "name": "Group",
      "attributes": {
        "level": "1"
      },
      "elements": [
        {
          "content": "empty",
          "namespace": "https://extension.example.org/ns",
          "name": "L2Empty"
        },
        {
          "content": "text",
          "namespace": "https://extension.example.org/ns",
          "name": "L2Text",
          "text": "two"
        },
        {
          "content": "elements",
          "namespace": "https://extension.example.org/ns",
          "name": "L2Group",
          "elements": [
            {
              "content": "empty",
              "namespace": "https://extension.example.org/ns",
              "name": "L3Empty",
              "attributes": {
                "a": ""
              }
            },
            {
              "content": "text",
              "namespace": "https://extension.example.org/ns",
              "name": "L3Text",
              "text": "three"
            },
            {
              "content": "elements",
              "namespace": "https://extension.example.org/ns",
              "name": "L3Group",
              "attributes": {
                "level": "3"
              },
              "elements": [
                {
                  "content": "empty",
                  "namespace": "https://extension.example.org/ns",
                  "name": "L4Empty"
                },
                {
                  "content": "text",
                  "namespace": "https://extension.example.org/ns",
                  "name": "L4Text",
                  "attributes": {
                    "level": "4"
                  },
                  "text": "four"
                }
              ]
            }
          ]
        }
      ]
    }
  ],
  "organization": {
    "names": [
      {
        "lang": "en",
        "text": "Example University"
      }
    ],
    "display_names": [
      {
        "lang": "en",
        "text": "Example University"
      }
    ],
    "urls": [
      {
        "lang": "en",
        "url": "https://www.example.org/"
      }
    ]
  },
  "contacts": [
    {
      "type": "technical",
      "given_name": "Operations",
      "email_addresses": [
        "mailto:ops@example.org"
      ],
      "sur_name": "Surname"
    }
  ],
  "entity_attributes": [
    {
      "name": "http://macedir.org/entity-category",
      "name_format": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
      "values": [
        {
          "type": "text",
          "text": "http://refeds.org/category/research-and-scholarship"
        }
      ]
    }
  ],
  "entity_extensions": [
    {
      "content": "empty",
      "namespace": "https://extension.example.org/ns",
      "name": "Flag"
    },
    {
      "content": "empty",
      "namespace": "https://extension.example.org/ns",
      "name": "FlagWithAttributes",
      "attributes": {
        "level": "1",
        "{http://www.w3.org/XML/1998/namespace}lang": "en",
        "{https://extension.example.org/other}kind": "a b"
      }
    },
    {
      "content": "text",
      "namespace": "https://extension.example.org/ns",
      "name": "Note",
      "text": "level 1 text"
    },
    {
      "content": "text",
      "namespace": "https://extension.example.org/ns",
      "name": "NoteWithAttributes",
      "attributes": {
        "kind": "x"
      },
      "text": " text with spaces "
    },
    {
      "content": "elements",
      "namespace": "https://extension.example.org/ns",
      "name": "Group",
      "attributes": {
        "level": "1"
      },
      "elements": [
        {
          "content": "empty",
          "namespace": "https://extension.example.org/ns",
          "name": "L2Empty"
        },
        {
          "content": "text",
          "namespace": "https://extension.example.org/ns",
          "name": "L2Text",
          "text": "two"
        },
        {
          "content": "elements",
          "namespace": "https://extension.example.org/ns",
          "name": "L2Group",
          "elements": [
            {
              "content": "empty",
              "namespace": "https://extension.example.org/ns",
              "name": "L3Empty",
              "attributes": {
                "a": ""
              }
            },
            {
              "content": "text",
              "namespace": "https://extension.example.org/ns",
              "name": "L3Text",
              "text": "three"
            },
            {
              "content": "elements",
              "namespace": "https://extension.example.org/ns",
              "name": "L3Group",
              "attributes": {
                "level": "3"
              },
              "elements": [
                {
                  "content": "empty",
                  "namespace": "https://extension.example.org/ns",
                  "name": "L4Empty"
                },
                {
                  "content": "text",
                  "namespace": "https://extension.example.org/ns",
                  "name": "L4Text",
                  "attributes": {
                    "level": "4"
                  },
                  "text": "four"
                }
              ]
            }
          ]
        }
      ]
    }
  ],
  "registration": {
    "authority": "https://registrar.example.org",
    "instant": "2026-01-02T03:04:05Z",
    "policies": [
      {
        "lang": "en",
        "url": "https://registrar.example.org/policy"
      }
    ]
  },
  "algorithm_support": {
    "digest_methods": [
      "sha256",
      "sha512"
    ],
    "signing_methods": [
      {
        "method": "rsa-pss-sha256",
        "min_key_bits": 3072,
        "max_key_bits": 16384
      },
      {
        "method": "ecdsa-sha384"
      }
    ]
  }
})DESC";
inline constexpr char ROUNDTRIP_IDP_ALL_MEMBERS_JSON[] = R"DESC({
  "document": "saml-glovebox-descriptor",
  "version": 1,
  "protocol": "saml",
  "conforms_to": [
    "web_sso"
  ],
  "role": "idp",
  "entity_id": "https://idp.example.org/metadata",
  "want_authn_requests_signed": false,
  "keys": [
    {
      "use": "signing",
      "certificate": {
        "source": "inline",
        "der_base64": "MIIBxjCCAUygAwIBAgIUe0vHy8almpnrtsQTQZ9DS78fMaUwCgYIKoZIzj0EAwIwGjEYMBYGA1UEAwwPaWRwLmV4YW1wbGUub3JnMB4XDTI2MTIwNjEzMDkxNloXDTM2MTIwMzEzMDkxNlowGjEYMBYGA1UEAwwPaWRwLmV4YW1wbGUub3JnMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE0biPXlD0zNLa1G5IhjkWWecsWLmMZ2Zs7bBQ0vCk6jFy3DV9j1wBkIyRZ+NHTwNERoNK/+OTCMEjLbDUkUbkV9igP3UtVTxvSYOz1x0mlhJ224M92EG1zkI9y9XzpTzOo1MwUTAdBgNVHQ4EFgQUyuHXWvhqCSlZhG5behRY9zPmn0cwHwYDVR0jBBgwFoAUyuHXWvhqCSlZhG5behRY9zPmn0cwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNoADBlAjEA4jzqU7Pmk/nUnTKFm3ZKPtn3/aCC//ZF25G2hY6LqB5Z4Dx2tKGv77LdhEhfRq4qAjAVaMlIpUc9c+Y5rUIm69459VhQyrHBlRlvjFpj3fcS3gTWWfYKeZSIpkhP8VoTrs8="
      }
    },
    {
      "use": "signing_and_encryption",
      "certificate": {
        "source": "inline",
        "der_base64": "QUJD"
      },
      "content_encryption_methods": [
        "aes256-gcm",
        "tripledes-cbc"
      ],
      "key_transport_methods": [
        "rsa-oaep-mgf1p"
      ]
    }
  ],
  "single_sign_on_services": [
    {
      "binding": "redirect",
      "location": "https://idp.example.org/sso"
    },
    {
      "binding": "post",
      "location": "https://idp.example.org/sso"
    }
  ],
  "single_logout_services": [
    {
      "binding": "redirect",
      "location": "https://idp.example.org/slo"
    }
  ],
  "name_id_formats": [
    "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
    "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
  ],
  "scopes": [
    {
      "match": "literal",
      "value": "example.org"
    },
    {
      "match": "regexp",
      "pattern": "^.+\\.example\\.org$"
    }
  ],
  "ui_info": {
    "display_names": [
      {
        "lang": "en",
        "text": "Example University"
      }
    ],
    "logos": [
      {
        "url": "https://idp.example.org/logo.png",
        "width_pixels": 200,
        "height_pixels": 80,
        "lang": "en"
      }
    ]
  },
  "disco_hints": {
    "ip_hints": [
      "192.0.2.0/24",
      "2001:db8::/32"
    ],
    "domain_hints": [
      "example.org"
    ],
    "geolocation_hints": [
      "geo:37.98,23.73"
    ]
  },
  "organization": {
    "names": [
      {
        "lang": "en",
        "text": "Example University"
      }
    ],
    "display_names": [
      {
        "lang": "en",
        "text": "Example University"
      }
    ],
    "urls": [
      {
        "lang": "en",
        "url": "https://www.example.org/"
      }
    ]
  },
  "contacts": [
    {
      "type": "technical",
      "given_name": "Operations",
      "email_addresses": [
        "mailto:ops@example.org"
      ]
    }
  ],
  "registration": {
    "authority": "https://federation.example.net/",
    "instant": "2024-03-01T09:00:00Z",
    "policies": [
      {
        "lang": "en",
        "url": "https://federation.example.net/policy"
      }
    ]
  },
  "entity_extensions": [
    {
      "content": "empty",
      "namespace": "https://extension.example.org/ns",
      "name": "Flag"
    },
    {
      "content": "empty",
      "namespace": "https://extension.example.org/ns",
      "name": "FlagWithAttributes",
      "attributes": {
        "level": "1",
        "{http://www.w3.org/XML/1998/namespace}lang": "en",
        "{https://extension.example.org/other}kind": "a b"
      }
    },
    {
      "content": "text",
      "namespace": "https://extension.example.org/ns",
      "name": "Note",
      "text": "level 1 text"
    },
    {
      "content": "text",
      "namespace": "https://extension.example.org/ns",
      "name": "NoteWithAttributes",
      "attributes": {
        "kind": "x"
      },
      "text": " text with spaces "
    },
    {
      "content": "elements",
      "namespace": "https://extension.example.org/ns",
      "name": "Group",
      "attributes": {
        "level": "1"
      },
      "elements": [
        {
          "content": "empty",
          "namespace": "https://extension.example.org/ns",
          "name": "L2Empty"
        },
        {
          "content": "text",
          "namespace": "https://extension.example.org/ns",
          "name": "L2Text",
          "text": "two"
        },
        {
          "content": "elements",
          "namespace": "https://extension.example.org/ns",
          "name": "L2Group",
          "elements": [
            {
              "content": "empty",
              "namespace": "https://extension.example.org/ns",
              "name": "L3Empty",
              "attributes": {
                "a": ""
              }
            },
            {
              "content": "text",
              "namespace": "https://extension.example.org/ns",
              "name": "L3Text",
              "text": "three"
            },
            {
              "content": "elements",
              "namespace": "https://extension.example.org/ns",
              "name": "L3Group",
              "attributes": {
                "level": "3"
              },
              "elements": [
                {
                  "content": "empty",
                  "namespace": "https://extension.example.org/ns",
                  "name": "L4Empty"
                },
                {
                  "content": "text",
                  "namespace": "https://extension.example.org/ns",
                  "name": "L4Text",
                  "attributes": {
                    "level": "4"
                  },
                  "text": "four"
                }
              ]
            }
          ]
        }
      ]
    }
  ],
  "role_extensions": [
    {
      "content": "empty",
      "namespace": "https://extension.example.org/ns",
      "name": "Flag"
    },
    {
      "content": "empty",
      "namespace": "https://extension.example.org/ns",
      "name": "FlagWithAttributes",
      "attributes": {
        "level": "1",
        "{http://www.w3.org/XML/1998/namespace}lang": "en",
        "{https://extension.example.org/other}kind": "a b"
      }
    },
    {
      "content": "text",
      "namespace": "https://extension.example.org/ns",
      "name": "Note",
      "text": "level 1 text"
    }
  ],
  "attributes": [
    {
      "name": "urn:oid:1.3.6.1.4.1.5923.1.1.1.6",
      "name_format": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
      "friendly_name": "eduPersonPrincipalName"
    },
    {
      "name": "urn:oid:2.5.4.3",
      "values": [
        {
          "type": "text",
          "text": "a value"
        },
        {
          "type": "typed_text",
          "xsi_type": {
            "namespace": "http://www.w3.org/2001/XMLSchema",
            "name": "anyURI"
          },
          "text": "https://example.org/x"
        },
        {
          "type": "typed_text",
          "xsi_type": {
            "namespace": "http://www.w3.org/2001/XMLSchema",
            "name": "string"
          },
          "text": ""
        }
      ]
    }
  ],
  "entity_attributes": [
    {
      "name": "http://macedir.org/entity-category",
      "name_format": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
      "values": [
        {
          "type": "text",
          "text": "http://refeds.org/category/research-and-scholarship"
        }
      ]
    }
  ],
  "algorithm_support": {
    "signing_methods": [
      {
        "method": "rsa-sha1"
      },
      {
        "method": "ecdsa-sha512",
        "max_key_bits": 521
      }
    ]
  }
})DESC";

SamlDescriptor saml_of(const Descriptor &descriptor) {
    switch (protocol_of(descriptor)) {
    case SamlDescriptor::protocol:
        return std::get<SamlDescriptor>(descriptor);
    }
}

std::string replace_once(std::string text, const std::string &from, const std::string &to) {
    const size_t position = text.find(from);
    if (position != std::string::npos) {
        text.replace(position, from.size(), to);
    }
    return text;
}

std::string replace_all(std::string text, const std::string &from, const std::string &to) {
    if (from.empty()) {
        return text;
    }
    size_t position = 0;
    while ((position = text.find(from, position)) != std::string::npos) {
        text.replace(position, from.size(), to);
        position = position + to.size();
    }
    return text;
}

void expect_decode_error(const std::string &text, const std::string &code) {
    bool refused = false;
    try {
        (void)json::decode_descriptor(text);
    } catch (const DescriptorError &error) {
        refused = true;
        CHECK_EQ(error.problem.code, code);
    } catch (...) {
        refused = true;
        CHECK(false);
    }
    CHECK(refused);
}

void expect_rule_problem(const std::string &text, const std::string &code) {
    SamlDescriptor descriptor = saml_of(json::decode_descriptor(text));
    std::vector<DescriptorProblem> problems = descriptor_rule_problems(descriptor);
    const std::vector<DescriptorProblem> profile_problems = descriptor_profile_problems(descriptor);
    problems.insert(problems.end(), profile_problems.begin(), profile_problems.end());
    bool found = false;
    for (const DescriptorProblem &problem : problems) {
        if (problem.code == code) {
            found = true;
        }
    }
    CHECK(found);
}

ReadDescriptor read_xml(const std::string &text, const std::vector<profiles::Profile> &profiles) {
    xml::Doc document = xml::parse_own(text, MAX_METADATA_BYTES);
    return read_descriptor(xml::root_of(document.get()), profiles);
}

void expect_xml_error(const std::string &text, const std::string &code,
                      const std::vector<profiles::Profile> &profiles) {
    bool refused = false;
    try {
        (void)read_xml(text, profiles);
    } catch (const DescriptorError &error) {
        refused = true;
        CHECK_EQ(error.problem.code, code);
    } catch (...) {
        refused = true;
        CHECK(false);
    }
    CHECK(refused);
}

std::string written_xml(const SamlDescriptor &descriptor, const DescriptorIssuance &issuance) {
    return serialize(write_descriptor(descriptor, issuance).get());
}

struct ValidFixture {
    std::string_view name;
    const char *json;
    std::vector<profiles::Profile> profiles;
};

void run_descriptor_json_tests() {
    const std::vector<ValidFixture> valid_fixtures = {
        {"web_sso sp", VALID_SP_WEB_SSO_JSON, {profiles::WEB_SSO}},
        {"web_sso idp", VALID_IDP_WEB_SSO_JSON, {profiles::WEB_SSO}},
        {"saml2int sp", VALID_SP_SAML2INT_JSON, {profiles::SAML2INT}},
        {"saml2int idp", VALID_IDP_SAML2INT_JSON, {profiles::SAML2INT}},
        {"eidas sp", VALID_SP_EIDAS_JSON, {profiles::EIDAS}},
        {"eidas idp", VALID_IDP_EIDAS_JSON, {profiles::EIDAS}},
        {"saml2int and eidas sp",
         VALID_SP_SAML2INT_EIDAS_JSON,
         {profiles::SAML2INT, profiles::EIDAS}},
        {"saml2int and eidas idp",
         VALID_IDP_SAML2INT_EIDAS_JSON,
         {profiles::SAML2INT, profiles::EIDAS}},
        {"round-trip sp all members", ROUNDTRIP_SP_ALL_MEMBERS_JSON, {profiles::WEB_SSO}},
    };
    run_test("descriptor JSON decode and encode round trip", {}, [&] {
        for (const ValidFixture &fixture : valid_fixtures) {
            const Descriptor descriptor = json::decode_descriptor(fixture.json);
            const SamlDescriptor saml = saml_of(descriptor);
            const std::string encoded = json::encode_descriptor(descriptor);
            const SamlDescriptor again = saml_of(json::decode_descriptor(encoded));
            CHECK(again == saml);
            CHECK(json::encode_descriptor(Descriptor{again}) == encoded);
            CHECK(descriptor_rule_problems(saml).empty());
            CHECK(descriptor_profile_problems(saml).empty());
        }
        const Descriptor descriptor = json::decode_descriptor(ROUNDTRIP_IDP_ALL_MEMBERS_JSON);
        const std::string encoded = json::encode_descriptor(descriptor);
        CHECK(saml_of(json::decode_descriptor(encoded)) == saml_of(descriptor));
    });

    const std::string base = VALID_SP_WEB_SSO_JSON;
    std::string long_entity = "https://example.org/";
    for (int number = 0; number < 600; number++) {
        long_entity += "\xC3\xA9";
    }
    const std::string fffe = "\xEF\xBF\xBE";
    const std::vector<std::pair<std::string, std::string>> invalid_json = {
        {"trailing data", base + "{}"},
        {"a comment", replace_once(base, "{", "{/* a comment */")},
        {"a byte order mark", "\xEF\xBB\xBF" + base},
        {"a member two times", replace_once(base, "\"document\": \"saml-glovebox-descriptor\",",
                                            "\"document\": \"saml-glovebox-descriptor\",\n"
                                            "  \"document\": \"saml-glovebox-descriptor\",")},
        {"a decimal version", replace_once(base, "\"version\": 1", "\"version\": 1.0")},
        {"a decimal default index",
         replace_once(base, "\"default_index\": 0", "\"default_index\": 0e0")},
        {"an unknown member", replace_once(base, "\"role\": \"sp\",",
                                           "\"role\": \"sp\",\n"
                                           "  \"unknown_member\": 1,")},
        {"an entity id over 1024 bytes",
         replace_once(base, "\"entity_id\": \"https://sp.example.org/metadata\"",
                      "\"entity_id\": \"" + long_entity + "\"")},
        {"a character that XML cannot have",
         replace_once(base, "\"text\": \"Example University\"", "\"text\": \"" + fffe + "\"")},
    };
    for (const auto &[name, text] : invalid_json) {
        const std::string code =
            name == "an entity id over 1024 bytes"
                ? "descriptor-ID-01"
                : (name == "a character that XML cannot have"
                       ? "descriptor-TEXT-02"
                       : (name == "a decimal version" || name == "a decimal default index" ||
                                  name == "an unknown member"
                              ? "descriptor-JSON-02"
                              : "descriptor-JSON-01"));
        run_test("descriptor JSON refuses " + name, {}, [&] { expect_decode_error(text, code); });
    }

    run_test("descriptor rule default index is in the list", {}, [&] {
        expect_rule_problem(replace_once(base, "\"default_index\": 0", "\"default_index\": 7"),
                            "descriptor-INDEX-02");
    });
    run_test("descriptor XML round-trip examples are valid", {}, [&] {
        DescriptorIssuance issuance = {.valid_until = "2030-01-01T00:00:00Z"};
        for (const ValidFixture &fixture : valid_fixtures) {
            const SamlDescriptor descriptor = saml_of(json::decode_descriptor(fixture.json));
            const SamlDescriptor resolved = resolve_descriptor(descriptor, ".");
            const std::string xml = written_xml(resolved, issuance);
            const ReadDescriptor read = read_xml(xml, fixture.profiles);
            CHECK(read.descriptor == resolved);
            CHECK(read.issuance.valid_until == issuance.valid_until);
            CHECK(!read.issuance.signed_root);
            CHECK(!descriptor_self_problem(xml, resolved, issuance).has_value());
            CHECK(written_xml(resolved, issuance) == xml);
        }
    });
}

void run_descriptor_xml_tests() {
    DescriptorIssuance issuance = {.valid_until = "2030-01-01T00:00:00Z"};
    const SamlDescriptor descriptor =
        resolve_descriptor(saml_of(json::decode_descriptor(ROUNDTRIP_SP_ALL_MEMBERS_JSON)), ".");
    const std::string base = written_xml(descriptor, issuance);
    const std::vector<profiles::Profile> conforms_to = {profiles::WEB_SSO};

    run_test("descriptor XML law 1 for the examples", {}, [&] {
        const std::vector<ValidFixture> examples = {
            {"web_sso sp", VALID_SP_WEB_SSO_JSON, {profiles::WEB_SSO}},
            {"web_sso idp", VALID_IDP_WEB_SSO_JSON, {profiles::WEB_SSO}},
            {"saml2int sp", VALID_SP_SAML2INT_JSON, {profiles::SAML2INT}},
            {"saml2int idp", VALID_IDP_SAML2INT_JSON, {profiles::SAML2INT}},
            {"eidas sp", VALID_SP_EIDAS_JSON, {profiles::EIDAS}},
            {"eidas idp", VALID_IDP_EIDAS_JSON, {profiles::EIDAS}},
            {"saml2int and eidas sp",
             VALID_SP_SAML2INT_EIDAS_JSON,
             {profiles::SAML2INT, profiles::EIDAS}},
            {"saml2int and eidas idp",
             VALID_IDP_SAML2INT_EIDAS_JSON,
             {profiles::SAML2INT, profiles::EIDAS}},
        };
        for (const ValidFixture &example : examples) {
            const SamlDescriptor resolved =
                resolve_descriptor(saml_of(json::decode_descriptor(example.json)), ".");
            const std::string xml = written_xml(resolved, issuance);
            const ReadDescriptor read = read_xml(xml, example.profiles);
            CHECK(read.descriptor == resolved);
            CHECK(read.issuance.valid_until == issuance.valid_until);
            CHECK(!read.issuance.signed_root);
        }
    });

    const std::string prefixes =
        replace_once(replace_once(replace_all(base, "md:", "m:"), "xmlns:md=", "xmlns:m="),
                     "<m:SPSSODescriptor ",
                     "<m:SPSSODescriptor xmlns:other=\"urn:oasis:names:tc:SAML:2.0:metadata\" ");
    const std::string attribute_order =
        replace_once(base,
                     "protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\" "
                     "AuthnRequestsSigned=\"true\" WantAssertionsSigned=\"true\"",
                     "WantAssertionsSigned=\"true\" AuthnRequestsSigned=\"true\" "
                     "protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\"");
    const std::string whitespace =
        replace_once(replace_all(base, "><md:", ">\n  <md:"), "</md:Organization>",
                     "<!-- a comment --></md:Organization>");
    const std::string value_forms = replace_once(
        replace_once(
            replace_once(base, "AuthnRequestsSigned=\"true\"", "AuthnRequestsSigned=\" 1 \""),
            "index=\"1\"", "index=\" 1 \""),
        "Location=\"https://sp.example.org/acs/2\"", "Location=\" https://sp.example.org/acs/2 \"");
    const std::string is_default =
        replace_once(base, "Location=\"https://sp.example.org/acs/2\" index=\"1\"",
                     "Location=\"https://sp.example.org/acs/2\" index=\"1\" isDefault=\"false\"");
    const std::string keywords =
        replace_once(base, "example research+data", " example\n\tresearch+data ");
    const std::string empty_element =
        replace_once(base, "<x1:Flag xmlns:x1=\"https://extension.example.org/ns\"/>",
                     "<x1:Flag xmlns:x1=\"https://extension.example.org/ns\"></x1:Flag>");
    const std::string cdata =
        replace_once(base, "<md:ServiceName xml:lang=\"en\">Example service",
                     "<md:ServiceName xml:lang=\"en\"><![CDATA[Example ]]>&#115;ervice");
    struct Law2Case {
        std::string_view name;
        std::string xml;
    };
    const std::vector<Law2Case> law2 = {
        {"prefixes", prefixes},
        {"attribute order", attribute_order},
        {"white space and comments", whitespace},
        {"value forms", value_forms},
        {"isDefault", is_default},
        {"keywords", keywords},
        {"empty element", empty_element},
        {"CDATA and references", cdata},
    };
    for (const Law2Case &row : law2) {
        run_test("descriptor XML accepts " + std::string(row.name), {}, [&] {
            CHECK(row.xml != base);
            const ReadDescriptor read = read_xml(row.xml, conforms_to);
            const std::string written = written_xml(read.descriptor, read.issuance);
            CHECK(written == base);
        });
    }

    const size_t role_start = base.find("<md:SPSSODescriptor");
    const size_t role_end =
        base.find("</md:SPSSODescriptor>") + std::string("</md:SPSSODescriptor>").size();
    const std::string role = base.substr(role_start, role_end - role_start);
    const std::string two_roles = base.substr(0, role_end) + role + base.substr(role_end);
    struct XmlErrorCase {
        std::string_view name;
        std::string xml;
        std::string code;
    };
    const std::vector<XmlErrorCase> cases = {
        {"an unknown element",
         replace_once(base, "<md:NameIDFormat>",
                      "<md:ManageNameIDService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:"
                      "HTTP-POST\" Location=\"https://sp.example.org/m\"/><md:NameIDFormat>"),
         "descriptor-XML-01"},
        {"an unknown attribute",
         replace_once(base, "<md:SPSSODescriptor ", "<md:SPSSODescriptor errorURL=\"https://e/\" "),
         "descriptor-XML-01"},
        {"text in element content",
         replace_once(base, "</md:Organization>", "text</md:Organization>"), "descriptor-XML-01"},
        {"another root", replace_all(base, "md:EntityDescriptor", "md:EntitiesDescriptor"),
         "descriptor-XML-02"},
        {"two roles", two_roles, "descriptor-XML-03"},
        {"another role descriptor",
         replace_once(base, "</md:SPSSODescriptor>",
                      "</md:SPSSODescriptor><md:AttributeAuthorityDescriptor "
                      "protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\"/>"),
         "descriptor-XML-03"},
        {"another protocol",
         replace_once(base, "protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\"",
                      "protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol "
                      "urn:oasis:names:tc:SAML:1.1:protocol\""),
         "descriptor-XML-03"},
        {"a SOAP endpoint",
         replace_once(base, "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",
                      "urn:oasis:names:tc:SAML:2.0:bindings:SOAP"),
         "descriptor-XML-04"},
        {"a key name", replace_once(base, "<ds:KeyInfo>", "<ds:KeyInfo><ds:KeyName>a</ds:KeyName>"),
         "descriptor-XML-05"},
        {"white space around a name",
         replace_once(base, "<md:ServiceName xml:lang=\"en\">Example service",
                      "<md:ServiceName xml:lang=\"en\"> Example service"),
         "descriptor-XML-06"},
        {"a boolean that is not one",
         replace_once(base, "AuthnRequestsSigned=\"true\"", "AuthnRequestsSigned=\"yes\""),
         "descriptor-XML-07"},
        {"a number with a sign",
         replace_once(base, "Location=\"https://sp.example.org/acs/2\" index=\"1\"",
                      "Location=\"https://sp.example.org/acs/2\" index=\"+1\""),
         "descriptor-XML-07"},
        {"a time with a fraction",
         replace_once(base, "2030-01-01T00:00:00Z", "2030-01-01T00:00:00.5Z"), "descriptor-XML-07"},
        {"no xml:lang", replace_once(base, "<md:ServiceName xml:lang=\"en\">", "<md:ServiceName>"),
         "descriptor-XML-08"},
        {"xml:space",
         replace_once(base, "<md:Organization>", "<md:Organization xml:space=\"preserve\">"),
         "descriptor-XML-08"},
        {"two defaults",
         replace_once(base, "Location=\"https://sp.example.org/acs/2\" index=\"1\"",
                      "Location=\"https://sp.example.org/acs/2\" index=\"1\" isDefault=\"true\""),
         "descriptor-XML-09"},
        {"a QName in a value", replace_once(base, ">four<", ">md:Name<"), "descriptor-XML-12"},
        {"a processing instruction",
         replace_once(base, "<md:Organization>", "<md:Organization><?target data?>"),
         "descriptor-XML-14"},
        {"xsi:nil",
         replace_once(base, "<saml:AttributeValue>", "<saml:AttributeValue xsi:nil=\"true\">"),
         "descriptor-XML-15"},
        {"a rule with a code",
         replace_once(base, "Location=\"https://sp.example.org/acs/2\" index=\"1\"",
                      "Location=\"https://sp.example.org/acs/2\" index=\"0\""),
         "descriptor-XML-16"},
    };
    for (const XmlErrorCase &row : cases) {
        run_test("descriptor XML refuses " + std::string(row.name), {}, [&] {
            CHECK(row.xml != base);
            expect_xml_error(row.xml, row.code, conforms_to);
        });
    }
}
} // namespace

void run_descriptor_tests() {
    use_default_limits();
    run_descriptor_json_tests();
    run_descriptor_xml_tests();
}
