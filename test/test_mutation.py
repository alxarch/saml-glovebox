"""Sends changed requests to the process: SPECIFICATION.md, section 15.2, "Mutation".

The changes are random with a fixed seed, so each run sends the same lines. For each line
the process must give one response of the correct shape, and must continue. A process that
stops (a Fil-C safety error has the status 133) fails the test.
"""

import json
import os
import random
import unittest

from harness import TEST_EXECUTABLE, Process, check_response

SEED = 20261201
ROUNDS = int(os.environ.get("MUTATION_ROUNDS", "4000"))

SEEDS = [
    b'{"jsonrpc":"2.0","id":1,"method":"rpc.discover"}',
    b'{"jsonrpc":"2.0","id":"abc","method":"rpc.discover","params":{}}',
    b'{"jsonrpc":"2.0","id":2,"method":"test.repeat","params":{"text":"ab","count":3}}',
    b'{"jsonrpc":"2.0","id":3,"method":"test.spin","params":{"milliseconds":0}}',
    b'{"jsonrpc":"2.0","id":-1.5e3,"method":"x","params":{"a":[1,{"b":null}],"c":"\\u00e9\\n"}}',
    b'[{"jsonrpc":"2.0","id":1,"method":"rpc.discover"}]',
]
TOKENS = [b"{", b"}", b"[", b"]", b'"', b"\\", b",", b":", b"null", b"true", b"-", b"0", b"1e999",
          b"\x00", b"\xff", b"\xc3", b"\xe2\x82", b"\\u0000", b"\\ud800", b" ", b"\t", b"\r"]  # fmt: skip


def mutate(random_source, line):
    """Returns `line` with one to four random changes. It has no line feed."""
    data = bytearray(line)
    for _ in range(random_source.randint(1, 4)):
        position = random_source.randint(0, len(data))
        choice = random_source.randint(0, 6)
        if choice == 0 and data:
            position = min(position, len(data) - 1)
            data[position] ^= 1 << random_source.randint(0, 7)
        elif choice == 1:
            data[position:position] = random_source.choice(TOKENS)
        elif choice == 2 and data:
            end = min(len(data), position + random_source.randint(1, 8))
            del data[position:end]
        elif choice == 3:
            end = min(len(data), position + random_source.randint(1, 16))
            data[position:position] = data[position:end] * random_source.randint(1, 30)
        elif choice == 4:
            del data[position:]
        elif choice == 5:
            data[position:position] = random_source.choice(
                [b"[", b"{", b'{"a":']
            ) * random_source.randint(1, 200)
        else:
            data[position:position] = random_source.randbytes(
                random_source.randint(1, 6)
            )
    return bytes(data).replace(b"\n", b" ")


VALUES = [None, True, False, 0, 1, -1, 2**31, 2**63, 2**64, 1.5, 1e300, "", "x", "rpc.discover",
          "test.repeat", "2.0", [], {}, [1, 2], {"text": "x", "count": 2}, {"milliseconds": 1}]  # fmt: skip
NAMES = [
    "jsonrpc",
    "id",
    "method",
    "params",
    "text",
    "count",
    "milliseconds",
    "extra",
    "",
]


def mutate_json(random_source, line):
    """Returns the request of `line` with one or two changed, added or removed members.

    The result is correct JSON, so it reaches the checks of the request and of the
    parameters, which a change of bytes does not reach often.
    """
    request = json.loads(line)
    if not isinstance(request, dict):
        request = request[0]
    for _ in range(random_source.randint(1, 2)):
        target = request
        if isinstance(request.get("params"), dict) and random_source.random() < 0.5:
            target = request["params"]
        choice = random_source.randint(0, 2)
        if choice == 0:
            target[random_source.choice(NAMES)] = random_source.choice(VALUES)
        elif choice == 1 and target:
            del target[random_source.choice(sorted(target))]
        elif target:
            target[random_source.choice(sorted(target))] = random_source.choice(VALUES)
    return json.dumps(request).encode()


class MutationTest(unittest.TestCase):
    def test_each_changed_request_gets_one_correct_response(self):
        random_source = random.Random(SEED)
        results = 0
        errors = 0
        with Process(
            "--limits-request-ms", "5000", executable=TEST_EXECUTABLE
        ) as process:
            for number in range(ROUNDS):
                seed = random_source.choice(SEEDS)
                if number % 2 == 0:
                    line = mutate(random_source, seed)
                else:
                    line = mutate_json(random_source, seed)
                response = process.exchange(line)
                self.assertIsNotNone(
                    response,
                    f"round {number}: the process stopped with status {process.process.poll()} for {line!r}",
                )
                check_response(self, response)
                if "result" in response:
                    results += 1
                else:
                    errors += 1
            # The process is in a good state after all the lines.
            self.assertIn("result", process.request("rpc.discover"))
        print(f"mutation: {ROUNDS} lines, {results} results, {errors} errors")
        # The changes must reach the two paths.
        self.assertGreater(results, ROUNDS // 50)
        self.assertGreater(errors, ROUNDS // 2)


if __name__ == "__main__":
    unittest.main()


MESSAGE_ROUNDS = int(os.environ.get("MESSAGE_MUTATION_ROUNDS", "1500"))
XML_TOKENS = [b"<", b">", b"/>", b"</", b'"', b"=", b"&", b"&amp;", b"&#x41;", b"<!--", b"-->", b"<![CDATA[", b"]]>",
              b"<?x ?>", b"<!DOCTYPE a>", b" ID=\"_a1\"", b" xml:id=\"_a1\"", b"<saml:Assertion>", b"</saml:Assertion>",
              b"<ds:Signature>", b"</ds:Signature>", b"<ds:Object>", b"#_a1", b"#_r1", b"\x00", b"\xff"]  # fmt: skip


def mutate_message(random_source, document):
    """Returns the XML of a message with one to three random changes."""
    data = bytearray(document)
    for _ in range(random_source.randint(1, 3)):
        position = random_source.randint(0, len(data))
        choice = random_source.randint(0, 5)
        if choice == 0 and data:
            position = min(position, len(data) - 1)
            data[position] ^= 1 << random_source.randint(0, 7)
        elif choice == 1:
            data[position:position] = random_source.choice(XML_TOKENS)
        elif choice == 2:
            end = min(len(data), position + random_source.randint(1, 40))
            del data[position:end]
        elif choice == 3:
            # A copy of a part of the message at a different place: the shape of signature
            # wrapping.
            start = random_source.randint(0, len(data))
            end = min(len(data), start + random_source.randint(1, 400))
            data[position:position] = data[start:end]
        elif choice == 4:
            # Two parts of the message change places.
            start = random_source.randint(0, len(data))
            end = min(len(data), start + random_source.randint(1, 200))
            part = data[start:end]
            del data[start:end]
            position = min(position, len(data))
            data[position:position] = part
        else:
            data[position:position] = b"evil"
    return bytes(data)


class MessageMutationTest(unittest.TestCase):
    """Changed copies of correct responses go to response.verify.

    A changed message is refused, or it gives a result in which each assertion is covered
    by a verified signature and no text of the attacker is in an assertion. The process
    must not stop.
    """

    def test_each_changed_response_is_refused_or_gives_only_signed_content(self):
        import json

        import saml
        import schema
        from harness import key
        from saml import (
            encode,
            encrypt,
            encrypted,
            login_assertion,
            login_response,
            sign,
            signature_template,
        )

        idp = key("idp")
        saml.clear_metadata()
        saml.write_metadata([idp])
        seeds = [
            sign(
                login_response(
                    login_assertion(
                        signature=signature_template("_a1"),
                        not_on_or_after=3600,
                        confirmation_not_on_or_after=3600,
                    )
                ),
                idp,
                "_a1",
            ),
            sign(
                login_response(
                    login_assertion(
                        not_on_or_after=3600, confirmation_not_on_or_after=3600
                    ),
                    signature=signature_template("_r1"),
                ),
                idp,
                "_r1",
            ),
            encrypt(
                sign(
                    login_response(
                        encrypted(
                            login_assertion(
                                signature=signature_template("_a1"),
                                not_on_or_after=3600,
                                confirmation_not_on_or_after=3600,
                            )
                        )
                    ),
                    idp,
                    "_a1",
                ),
                key("main"),
                "_a1",
            ),
        ]
        seeds = [seed.encode() for seed in seeds]
        result_schema = schema.result_schema("response.verify")
        # The seeds answer the request "_request1" of the identity provider.
        require = {
            "mode": "solicited",
            "request_id": "_request1",
            "issuer": saml.IDP,
            "recipient": saml.ACS,
        }

        random_source = random.Random(SEED + 1)
        results = 0
        with Process("--limits-request-ms", "5000") as process:
            for seed in seeds:
                response = process.request(
                    "response.verify",
                    {
                        "message": {"binding": "post", "encoded": encode(seed)},
                        "require": require,
                    },
                )
                self.assertIn("result", response, response)
            for number in range(MESSAGE_ROUNDS):
                document = mutate_message(random_source, random_source.choice(seeds))
                response = process.request(
                    "response.verify",
                    {
                        "message": {"binding": "post", "encoded": encode(document)},
                        "require": require,
                    },
                )
                self.assertIsNotNone(
                    response,
                    f"round {number}: the process stopped with status {process.process.poll()}",
                )
                check_response(self, response)
                if "error" in response:
                    continue
                results += 1
                result = response["result"]
                self.assertEqual(schema.problems(result, result_schema), [], number)
                for assertion in result["assertions"]:
                    self.assertIn(
                        assertion["covered_by"], ["own_signature", "response_signature"]
                    )
                    # The text "evil" is in no value of an assertion: a change of signed
                    # content makes the signature not valid.
                    self.assertNotIn("evil", json.dumps(assertion), document)
        print(f"message mutation: {MESSAGE_ROUNDS} messages, {results} results")
        # A change in a comment-free place outside of the signed element can give a result.
        self.assertLess(results, MESSAGE_ROUNDS // 2)
