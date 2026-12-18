"""Tests of the replay contract of response.verify and process.describe.

SPECIFICATION.md, section 6.6. The process reports one entry for each accepted assertion
and the contract that the gate needs for its fixed PostgreSQL function. The process has no
database client, so these tests need no database server.
"""

import calendar
import datetime
import hashlib
import json
import os
import subprocess
import unittest

import schema
from harness import EXECUTABLE, Process
from saml import IDP, login_assertion, login_response, sign, signature_template
from test_response import ResponseTestCase

POSTGRES_CONTRACT = {
    "authority": "gate",
    "dialect": "postgres",
    "contract_version": 1,
    "schema_version": 1,
    "function_version": 1,
}

# The fixed vector of the contract, computed independently:
# sha256(b"saml-glovebox-replay-v1\x00https://idp.example.org/idp\x00_a1").
KNOWN_KEY = "701bab60da662d193cb73f9bc916306c3417176b8b8f8154a41fb868fedcc2d8"


def seconds(text):
    """The Unix seconds of a time as a result gives it."""
    parsed = datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
    return calendar.timegm(parsed.timetuple())


def expected_key(issuer, assertion_id):
    """The exact replay key of the contract vector."""
    return hashlib.sha256(
        b"saml-glovebox-replay-v1\x00" + issuer.encode() + b"\x00" + assertion_id.encode()
    ).hexdigest()


def sql_path():
    """The canonical SQL in the repository, or in the test image."""
    directory = os.path.dirname(os.path.abspath(__file__))
    for candidate in [
        os.path.join(directory, "..", "sql", "replay", "0001_replay.sql"),
        os.path.join(directory, "sql", "replay", "0001_replay.sql"),
    ]:
        if os.path.exists(candidate):
            return os.path.realpath(candidate)
    raise FileNotFoundError("sql/replay/0001_replay.sql")


class ReplayResultTest(ResponseTestCase):
    def test_one_entry_for_one_accepted_assertion(self):
        result = self.result(
            self.signed({"not_on_or_after": 600, "confirmation_not_on_or_after": 120}),
            "--checks-clock-skew-seconds",
            "0",
        )
        self.assertEqual(len(result["assertions"]), 1)
        self.assertEqual(len(result["replay"]), 1)
        entry = result["replay"][0]
        self.assertEqual(entry["replay_key"], KNOWN_KEY)
        self.assertEqual(entry["replay_key"], expected_key(IDP, "_a1"))
        self.assertRegex(entry["replay_key"], r"^[0-9a-f]{64}$")
        self.assertEqual(
            result["replay_contract"],
            POSTGRES_CONTRACT,
        )
        assertion = result["assertions"][0]
        condition = seconds(assertion["conditions"]["not_on_or_after"])
        confirmation = seconds(assertion["subject"]["confirmation"]["not_on_or_after"])
        self.assertLess(confirmation, condition)
        self.assertEqual(entry["expires_at_ms"], min(condition, confirmation) * 1000)

    def test_expiry_includes_the_configured_clock_skew(self):
        result = self.result(
            self.signed({"not_on_or_after": 600, "confirmation_not_on_or_after": 120}),
            "--checks-clock-skew-seconds",
            "60",
        )
        assertion = result["assertions"][0]
        condition = seconds(assertion["conditions"]["not_on_or_after"])
        confirmation = seconds(assertion["subject"]["confirmation"]["not_on_or_after"])
        self.assertEqual(
            result["replay"][0]["expires_at_ms"],
            (min(condition, confirmation) + 60) * 1000,
        )

    def test_two_accepted_assertions_have_two_distinct_entries(self):
        document = login_response(
            login_assertion(assertion_id="_a1", request_id="_request1")
            + login_assertion(assertion_id="_a2", request_id="_request1"),
            signature=signature_template("_r1"),
        )
        result = self.result(
            sign(document, self.idp, "_r1"), "--checks-clock-skew-seconds", "0"
        )
        self.assertEqual([item["id"] for item in result["assertions"]], ["_a1", "_a2"])
        self.assertEqual(
            [item["replay_key"] for item in result["replay"]],
            [expected_key(IDP, "_a1"), expected_key(IDP, "_a2")],
        )
        self.assertEqual(len({item["replay_key"] for item in result["replay"]}), 2)

    def test_non_success_has_no_entries(self):
        requester = "urn:oasis:names:tc:SAML:2.0:status:Requester"
        document = login_response(
            "",
            status=requester,
            signature=signature_template("_r1"),
        )
        # The response is the error `status`: no result, and so no entry to reserve.
        response = self.verify(sign(document, self.idp, "_r1"))
        self.assertEqual(response["error"]["code"], -32008, response)
        self.assertNotIn("replay", json.dumps(response))

    def test_more_than_256_accepted_assertions_is_a_limit(self):
        assertions = "".join(
            login_assertion(assertion_id=f"_a{index}", request_id="_request1")
            for index in range(257)
        )
        document = login_response(assertions, signature=signature_template("_r1"))
        response = self.verify(sign(document, self.idp, "_r1"))
        self.assertIn("error", response, response)
        self.assertEqual(response["error"]["code"], -32001)
        self.assertEqual(response["error"]["data"]["reason"], "limit")
        self.assertEqual(response["error"]["data"]["detail"], "replay_entries")

    def test_process_info_reports_the_reporting_contract(self):
        with Process() as process:
            response = process.request("process.describe")
        self.assertIn("result", response, response)
        self.assertEqual(
            schema.problems(response["result"], schema.result_schema("process.describe")),
            [],
        )
        self.assertEqual(
            response["result"]["replay"],
            {"mode": "report", **POSTGRES_CONTRACT},
        )


class SchemaTest(unittest.TestCase):
    def test_the_replay_schemas_agree(self):
        schemas = schema.DOCUMENT["components"]["schemas"]
        contract = schemas["ReplayContract"]
        process = schemas["ProcessReplay"]
        # The process object is the contract with a mode. Do not let the two drift.
        self.assertEqual(
            set(process["properties"]), set(contract["properties"]) | {"mode"}
        )
        self.assertEqual(set(process["required"]), set(contract["required"]) | {"mode"})
        entry = schemas["ReplayEntry"]
        self.assertEqual(entry["properties"]["replay_key"]["minLength"], 64)
        self.assertEqual(entry["properties"]["replay_key"]["maxLength"], 64)
        self.assertEqual(entry["properties"]["replay_key"]["pattern"], "^[0-9a-f]{64}$")
        self.assertEqual(entry["properties"]["expires_at_ms"]["type"], "integer")
        response = schemas["VerifiedResponse"]
        self.assertIn("replay", response["required"])
        self.assertIn("replay_contract", response["required"])
        self.assertEqual(response["properties"]["replay"]["maxItems"], 256)
        self.assertEqual(
            response["properties"]["replay"]["items"],
            {"$ref": "#/components/schemas/ReplayEntry"},
        )
        self.assertEqual(
            response["properties"]["replay_contract"]["$ref"],
            "#/components/schemas/ReplayContract",
        )
        # The replay interlock is in the process.describe shape of the sp and idp modes.
        for name in ["ProcessInfoSp", "ProcessInfoIdp"]:
            info = schema.DOCUMENT["components"]["schemas"][name]
            self.assertIn("replay", info["required"])
            self.assertEqual(
                info["properties"]["replay"]["$ref"],
                "#/components/schemas/ProcessReplay",
            )


class MigrationsTest(unittest.TestCase):
    def run_saml_glovebox(self, *options):
        return subprocess.run(
            [EXECUTABLE, *options],
            capture_output=True,
            timeout=10,
            check=False,
        )

    def test_print_migrations_is_the_canonical_sql(self):
        with open(sql_path(), "rb") as file:
            expected = file.read()
        result = self.run_saml_glovebox("sql", "migrations")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(result.stdout, expected)

    def test_print_migrations_json_has_the_checksum(self):
        with open(sql_path(), "rb") as file:
            expected = file.read()
        result = self.run_saml_glovebox("sql", "migrations", "--format", "json")
        self.assertEqual(result.returncode, 0, result.stderr)
        migrations = json.loads(result.stdout.decode())
        self.assertIsInstance(migrations, list)
        migration = next(item for item in migrations if item["version"] == 1)
        self.assertEqual(set(migration), {"version", "name", "sha256", "sql"})
        self.assertEqual(migration["name"], "replay")
        self.assertEqual(migration["sql"].encode(), expected)
        self.assertEqual(migration["sha256"], hashlib.sha256(expected).hexdigest())
        self.assertEqual(
            migration["sha256"], hashlib.sha256(migration["sql"].encode()).hexdigest()
        )

    def test_sql_schema_version(self):
        result = self.run_saml_glovebox("sql", "schema-version")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"1\n")

    def test_another_format_is_refused(self):
        result = self.run_saml_glovebox("sql", "migrations", "--format", "text")
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"--format must be one of: sql, json", result.stderr)
        result = self.run_saml_glovebox("sql", "migrations", "--format", "sql")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, self.run_saml_glovebox("sql", "migrations").stdout)
        result = self.run_saml_glovebox("sql", "schema-version", "--format", "json")
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"the option is not known: --format", result.stderr)

    def test_help_names_the_commands(self):
        result = self.run_saml_glovebox("help")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"saml-glovebox sql migrations [--format FORMAT]", result.stdout)
        self.assertIn(b"saml-glovebox sql schema-version", result.stdout)

    def test_sql_has_the_contract(self):
        with open(sql_path(), encoding="utf-8") as file:
            text = file.read()
        for needle in [
            "CREATE SCHEMA IF NOT EXISTS saml_glovebox",
            "CREATE TABLE IF NOT EXISTS saml_glovebox.replay",
            "PRIMARY KEY (namespace, replay_key)",
            "CREATE TABLE IF NOT EXISTS saml_glovebox.schema_version",
            "VALUES ('replay', 1)",
            "GREATEST(saml_glovebox.schema_version.version, EXCLUDED.version)",
            "saml_glovebox_replay_expires_at_idx",
            "CREATE OR REPLACE FUNCTION saml_glovebox.lock_replay_v1",
            "SECURITY INVOKER",
            "SET search_path = pg_catalog, saml_glovebox",
            "char_length(p_namespace) > 128",
            "jsonb_typeof(p_entries) IS DISTINCT FROM 'array'",
            "v_count > 256",
            "'^[0-9a-f]{64}$'",
            "length(entry.value->>'replay_key') <> 64",
            "length(entry.value->>'expires_at_ms') > 19",
            "253402300800000",
            "expires_at_ms",
            "- 'replay_key' - 'expires_at_ms'",
            "interval '1 millisecond'",
            "HAVING count(*) > 1",
            "jsonb_array_elements(p_entries)",
            "ON CONFLICT DO NOTHING",
            "GET DIAGNOSTICS v_inserted = ROW_COUNT",
            "ERRCODE = '22023'",
            "ERRCODE = '54000'",
            "ERRCODE = 'P0001'",
            "REVOKE ALL ON SCHEMA saml_glovebox FROM PUBLIC",
            "REVOKE ALL ON TABLE saml_glovebox.schema_version FROM PUBLIC",
            "REVOKE ALL ON TABLE saml_glovebox.replay FROM PUBLIC",
            "REVOKE ALL ON FUNCTION saml_glovebox.lock_replay_v1(text, jsonb) FROM PUBLIC",
        ]:
            self.assertIn(needle, text)


if __name__ == "__main__":
    unittest.main()
