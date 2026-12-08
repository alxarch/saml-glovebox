"""Integration tests of the PostgreSQL replay DDL and function.

These tests need a running PostgreSQL server 16 or later. The sealed `test` stage does
not run them. CI runs them against PostgreSQL 16, 17 and 18 with
`test:saml-glovebox:postgres`; locally, use the Dockerfile target `test-postgres` with a
`postgres` container, for example:

    docker build --target test-postgres -t saml-glovebox-test-postgres projects/saml-glovebox
    docker run --rm --network saml-glovebox-pg-net \
      -e SAML_GLOVEBOX_POSTGRES_URL=postgresql://saml_glovebox:saml_glovebox@saml-glovebox-pg:5432/saml_glovebox \
      saml-glovebox-test-postgres

The test needs `psql`, Python 3 and the executable. It is not discovered by
`test/run_tests.py` because it is not in the top-level test directory and it needs a
database server.
"""

import hashlib
import json
import os
import subprocess
import time
import unittest
from datetime import datetime, timedelta, timezone

POSTGRES_URL = os.environ.get("SAML_GLOVEBOX_POSTGRES_URL")
SAML_GLOVEBOX = os.environ.get("SAML_GLOVEBOX", "/usr/bin/saml-glovebox")
PSQL = os.environ.get("PSQL", "psql")


def text_sql(value):
    """A text SQL literal, or NULL."""
    if value is None:
        return "NULL"
    return "'" + value.replace("'", "''") + "'"


def entries_sql(value):
    """A JSONB SQL literal for a Python value, or NULL."""
    if value is None:
        return "NULL::jsonb"
    return text_sql(json.dumps(value, separators=(",", ":"))) + "::jsonb"


def key(name):
    """A stable 64-character lowercase hexadecimal replay key."""
    return hashlib.sha256(name.encode()).hexdigest()


def future_ms():
    """A time that is in the future for the whole test run."""
    return int(time.time() * 1000) + 3 * 60 * 60 * 1000


def entry(name, expires_at_ms):
    return {"replay_key": key(name), "expires_at_ms": expires_at_ms}


def find_sql():
    """The canonical SQL in the repository, or in the test image."""
    here = os.path.dirname(os.path.abspath(__file__))
    for candidate in [
        os.path.join(here, "..", "sql", "replay", "0001_replay.sql"),
        os.path.join(here, "..", "..", "sql", "replay", "0001_replay.sql"),
    ]:
        if os.path.exists(candidate):
            return os.path.realpath(candidate)
    raise FileNotFoundError("sql/replay/0001_replay.sql")


@unittest.skipUnless(POSTGRES_URL, "SAML_GLOVEBOX_POSTGRES_URL is not set")
class ReplayPostgresTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.url = POSTGRES_URL
        cls.sql_path = find_sql()
        if not os.access(SAML_GLOVEBOX, os.X_OK):
            raise AssertionError(f"SAML_GLOVEBOX is not executable: {SAML_GLOVEBOX}")

        # A fresh schema and a fresh test helper for each run. The CI database is
        # disposable; this also makes a local run repeatable.
        cls.psql("DROP SCHEMA IF EXISTS saml-glovebox CASCADE")
        cls.psql("DROP SCHEMA IF EXISTS replay_test CASCADE")
        cls.apply_sql()
        cls.apply_sql()
        cls.psql("CREATE SCHEMA replay_test")
        cls.psql(
            """
CREATE OR REPLACE FUNCTION replay_test.call(p_namespace text, p_entries jsonb)
RETURNS text
LANGUAGE plpgsql
AS $$
BEGIN
    PERFORM saml_glovebox.lock_replay_v1(p_namespace, p_entries);
    RETURN 'ok';
EXCEPTION WHEN OTHERS THEN
    RETURN SQLSTATE;
END;
$$;

CREATE OR REPLACE FUNCTION replay_test.call_at(
    p_start timestamptz, p_namespace text, p_entries jsonb)
RETURNS text
LANGUAGE plpgsql
AS $$
BEGIN
    PERFORM pg_sleep(LEAST(5::double precision,
        GREATEST(0::double precision,
            EXTRACT(EPOCH FROM (p_start - clock_timestamp()))::double precision)));
    PERFORM saml_glovebox.lock_replay_v1(p_namespace, p_entries);
    RETURN 'ok';
EXCEPTION WHEN OTHERS THEN
    RETURN SQLSTATE;
END;
$$;
"""
        )

    @classmethod
    def psql(cls, sql, check=True, timeout=30):
        result = subprocess.run(
            [
                PSQL,
                cls.url,
                "-X",
                "-q",
                "-A",
                "-t",
                "-v",
                "ON_ERROR_STOP=1",
                "-c",
                sql,
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if check and result.returncode != 0:
            raise AssertionError(f"psql failed:\n{result.stderr}\nSQL:\n{sql}")
        return result

    @classmethod
    def apply_sql(cls):
        result = subprocess.run(
            [
                PSQL,
                cls.url,
                "-X",
                "-q",
                "-v",
                "ON_ERROR_STOP=1",
                "-f",
                cls.sql_path,
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if result.returncode != 0:
            raise AssertionError(f"the DDL failed:\n{result.stderr}")

    @classmethod
    def run_script(cls, script):
        result = subprocess.run(
            [
                PSQL,
                cls.url,
                "-X",
                "-q",
                "-v",
                "ON_ERROR_STOP=1",
                "-f",
                "-",
            ],
            input=script,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if result.returncode != 0:
            raise AssertionError(f"psql script failed:\n{result.stderr}")

    @classmethod
    def scalar(cls, sql):
        return cls.psql(sql).stdout.strip()

    @classmethod
    def call(cls, namespace, entries):
        sql = (
            f"SELECT saml_glovebox.lock_replay_v1({text_sql(namespace)}, "
            f"{entries_sql(entries)});"
        )
        return int(cls.scalar(sql))

    @classmethod
    def call_state(cls, namespace_sql, entries):
        sql = f"SELECT replay_test.call({namespace_sql}, {entries_sql(entries)});"
        return cls.scalar(sql)

    @classmethod
    def count(cls, namespace, replay_key):
        sql = (
            f"SELECT count(*) FROM saml_glovebox.replay WHERE namespace = "
            f"{text_sql(namespace)} AND replay_key = "
            f"decode({text_sql(replay_key)}, 'hex');"
        )
        return int(cls.scalar(sql))

    @classmethod
    def row_count(cls, namespace):
        return int(
            cls.scalar(
                f"SELECT count(*) FROM saml_glovebox.replay WHERE namespace = "
                f"{text_sql(namespace)};"
            )
        )

    def test_cli_embeds_the_repository_sql(self):
        with open(self.sql_path, "rb") as file:
            expected = file.read()
        result = subprocess.run(
            [SAML_GLOVEBOX, "sql", "migrations"],
            capture_output=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, expected)

        result = subprocess.run(
            [SAML_GLOVEBOX, "sql", "migrations", "--format", "json"],
            capture_output=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        migrations = json.loads(result.stdout.decode())
        migration = next(item for item in migrations if item["version"] == 1)
        self.assertEqual(migration["sha256"], hashlib.sha256(expected).hexdigest())
        self.assertEqual(migration["sql"].encode(), expected)

        result = subprocess.run(
            [SAML_GLOVEBOX, "sql", "schema-version"],
            capture_output=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"1\n")

    def test_ddl_is_idempotent(self):
        self.apply_sql()
        self.assertEqual(
            self.scalar(
                "SELECT count(*) FROM pg_proc WHERE oid = "
                "'saml_glovebox.lock_replay_v1(text,jsonb)'::regprocedure;"
            ),
            "1",
        )
        self.assertEqual(
            self.scalar(
                "SELECT count(*) FROM pg_class c JOIN pg_namespace n "
                "ON n.oid = c.relnamespace WHERE n.nspname = 'saml-glovebox' "
                "AND c.relname = 'replay' AND c.relkind = 'r';"
            ),
            "1",
        )
        self.assertEqual(
            self.scalar(
                "SELECT count(*) FROM pg_indexes WHERE schemaname = 'saml-glovebox' "
                "AND tablename = 'replay' "
                "AND indexname = 'saml_glovebox_replay_expires_at_idx';"
            ),
            "1",
        )
        self.assertEqual(
            self.scalar(
                "SELECT version FROM saml_glovebox.schema_version "
                "WHERE component = 'replay';"
            ),
            "1",
        )

    def test_security_invoker_search_path_and_public_revokes(self):
        self.assertEqual(
            self.scalar(
                "SELECT (prosecdef = false AND EXISTS ("
                "SELECT 1 FROM unnest(proconfig) AS setting "
                "WHERE setting LIKE 'search_path=%' "
                "AND setting LIKE '%pg_catalog%' AND setting LIKE '%saml-glovebox%'"
                "))::text FROM pg_proc WHERE oid = "
                "'saml_glovebox.lock_replay_v1(text,jsonb)'::regprocedure;"
            ),
            "true",
        )
        self.assertEqual(
            self.scalar(
                "SELECT count(*)::text FROM ("
                "SELECT a.grantee FROM pg_class c, "
                "aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) a "
                "WHERE c.oid = 'saml_glovebox.replay'::regclass "
                "UNION ALL "
                "SELECT a.grantee FROM pg_class c, "
                "aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) a "
                "WHERE c.oid = 'saml_glovebox.schema_version'::regclass "
                "UNION ALL "
                "SELECT a.grantee FROM pg_proc p, "
                "aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a "
                "WHERE p.oid = 'saml_glovebox.lock_replay_v1(text,jsonb)'::regprocedure "
                "UNION ALL "
                "SELECT a.grantee FROM pg_namespace n, "
                "aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) a "
                "WHERE n.oid = 'saml-glovebox'::regnamespace"
                ") AS grants WHERE grants.grantee = 0;"
            ),
            "0",
        )

    def test_insert_returns_count_and_keeps_exact_milliseconds(self):
        namespace = "insert"
        first_ms = future_ms()
        second_ms = first_ms + 1
        first = entry("insert-first", first_ms)
        second = entry("insert-second", second_ms)
        self.assertEqual(self.call(namespace, [first, second]), 2)
        self.assertEqual(self.row_count(namespace), 2)
        for milliseconds in [first_ms, second_ms]:
            self.assertEqual(
                self.scalar(
                    "SELECT count(*) FROM saml_glovebox.replay WHERE namespace = "
                    f"{text_sql(namespace)} AND expires_at = to_timestamp(0) + "
                    f"({milliseconds})::double precision * interval '1 millisecond';"
                ),
                "1",
            )

    def test_same_key_twice_is_p0001_and_leaves_no_partial_set(self):
        namespace = "duplicate"
        first = entry("duplicate-first", future_ms())
        second = entry("duplicate-second", future_ms())
        self.assertEqual(self.call(namespace, [first]), 1)
        self.assertEqual(self.call_state(text_sql(namespace), [first, second]), "P0001")
        self.assertEqual(self.count(namespace, first["replay_key"]), 1)
        self.assertEqual(self.count(namespace, second["replay_key"]), 0)

    def test_rollback_removes_the_keys_of_the_login(self):
        namespace = "rollback"
        first = entry("rollback-first", future_ms())
        second = entry("rollback-second", future_ms())
        namespace_sql = text_sql(namespace)
        self.run_script(
            f"""
BEGIN;
SELECT saml_glovebox.lock_replay_v1({namespace_sql}, {entries_sql([first])});
DO $rollback$
DECLARE
    v_state text;
BEGIN
    BEGIN
        PERFORM saml_glovebox.lock_replay_v1(
            {namespace_sql}, {entries_sql([first, second])});
    EXCEPTION WHEN OTHERS THEN
        v_state := SQLSTATE;
    END;
    IF v_state IS DISTINCT FROM 'P0001' THEN
        RAISE EXCEPTION 'expected P0001, got %', coalesce(v_state, 'no error');
    END IF;
END
$rollback$;
ROLLBACK;
"""
        )
        self.assertEqual(self.count(namespace, first["replay_key"]), 0)
        self.assertEqual(self.count(namespace, second["replay_key"]), 0)

    @classmethod
    def call_at_states(cls, namespace, entries_list, start_at):
        """Call the function in separate processes, all released at `start_at`."""
        sql = [
            (
                f"SELECT replay_test.call_at({text_sql(start_at)}::timestamptz, "
                f"{text_sql(namespace)}, {entries_sql(entries)});"
            )
            for entries in entries_list
        ]
        processes = [
            subprocess.Popen(
                [
                    PSQL,
                    cls.url,
                    "-X",
                    "-q",
                    "-A",
                    "-t",
                    "-v",
                    "ON_ERROR_STOP=1",
                    "-c",
                    statement,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for statement in sql
        ]
        results = [process.communicate(timeout=60) for process in processes]
        if not all(process.returncode == 0 for process in processes):
            raise AssertionError(
                "a concurrent caller failed:\n"
                + "\n".join(stderr for _, stderr in results)
            )
        return sorted(stdout.strip() for stdout, _ in results)

    def test_many_concurrent_callers_have_one_winner(self):
        namespace = "concurrent"
        item = entry("concurrent", future_ms())
        start_at = (datetime.now(timezone.utc) + timedelta(seconds=2)).isoformat()
        states = self.call_at_states(namespace, [[item] for _ in range(8)], start_at)
        self.assertEqual(states.count("ok"), 1)
        self.assertEqual(states.count("P0001"), 7)
        self.assertEqual(self.count(namespace, item["replay_key"]), 1)

    def test_concurrent_overlapping_sets_are_atomic(self):
        namespace = "concurrent-atomic"
        shared = entry("concurrent-atomic-shared", future_ms())
        left = entry("concurrent-atomic-left", future_ms())
        right = entry("concurrent-atomic-right", future_ms())
        # The unique key is first, so the losing call inserts it and then meets the
        # shared key. The exception must remove the unique key too.
        start_at = (datetime.now(timezone.utc) + timedelta(seconds=2)).isoformat()
        states = self.call_at_states(
            namespace, [[left, shared], [right, shared]], start_at
        )
        self.assertEqual(states, ["P0001", "ok"])
        self.assertEqual(self.count(namespace, shared["replay_key"]), 1)
        self.assertEqual(
            self.count(namespace, left["replay_key"])
            + self.count(namespace, right["replay_key"]),
            1,
        )
        self.assertEqual(self.row_count(namespace), 2)

    def test_concurrent_disjoint_keys_all_succeed(self):
        namespace = "concurrent-disjoint"
        entries = [
            entry(f"concurrent-disjoint-{index}", future_ms()) for index in range(8)
        ]
        start_at = (datetime.now(timezone.utc) + timedelta(seconds=2)).isoformat()
        states = self.call_at_states(namespace, [[item] for item in entries], start_at)
        self.assertEqual(states, ["ok"] * 8)
        self.assertEqual(self.row_count(namespace), 8)

    def test_empty_array_returns_zero(self):
        self.assertEqual(self.call("empty", []), 0)
        self.assertEqual(self.row_count("empty"), 0)

    def test_namespace_separates_the_same_key(self):
        item = entry("namespace", future_ms())
        self.assertEqual(self.call("namespace-one", [item]), 1)
        self.assertEqual(self.call("namespace-two", [item]), 1)
        self.assertEqual(self.row_count("namespace-one"), 1)
        self.assertEqual(self.row_count("namespace-two"), 1)

    def test_bad_namespace_is_22023(self):
        for namespace_sql in ["NULL", "''", text_sql("x" * 129)]:
            with self.subTest(namespace=namespace_sql):
                self.assertEqual(
                    self.call_state(namespace_sql, []),
                    "22023",
                )

    def test_bad_entries_are_22023(self):
        future = future_ms()
        valid_key = key("bad-valid")
        cases = [
            None,
            {},
            [1],
            [{"expires_at_ms": future}],
            [{"replay_key": valid_key}],
            [{"replay_key": valid_key, "expires_at_ms": future, "extra": 1}],
            [{"replay_key": valid_key.upper(), "expires_at_ms": future}],
            [{"replay_key": valid_key[:63], "expires_at_ms": future}],
            [{"replay_key": "g" * 64, "expires_at_ms": future}],
            [{"replay_key": valid_key, "expires_at_ms": str(future)}],
            [{"replay_key": valid_key, "expires_at_ms": 1.5}],
            [{"replay_key": valid_key, "expires_at_ms": -1}],
            [{"replay_key": valid_key, "expires_at_ms": 10**19}],
            [
                {
                    "replay_key": valid_key,
                    "expires_at_ms": int(time.time() * 1000) - 1000,
                }
            ],
            [{"replay_key": valid_key, "expires_at_ms": 253402300800001}],
        ]
        for entries in cases:
            with self.subTest(entries=entries):
                self.assertEqual(
                    self.call_state(text_sql("bad-entries"), entries),
                    "22023",
                )
        self.assertEqual(self.row_count("bad-entries"), 0)

    def test_expiry_upper_bound(self):
        namespace = "upper-bound"
        accepted = entry("upper-accepted", 253402300800000)
        rejected = entry("upper-rejected", 253402300800001)
        self.assertEqual(self.call(namespace, [accepted]), 1)
        self.assertEqual(self.call_state(text_sql(namespace), [rejected]), "22023")
        self.assertEqual(self.count(namespace, rejected["replay_key"]), 0)

    def test_too_many_entries_is_54000(self):
        entries = [entry(f"too-many-{index}", future_ms()) for index in range(257)]
        self.assertEqual(self.call_state(text_sql("too-many"), entries), "54000")


if __name__ == "__main__":
    if not POSTGRES_URL:
        raise SystemExit("SAML_GLOVEBOX_POSTGRES_URL is not set")
    unittest.main()
