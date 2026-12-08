-- saml-glovebox replay lock: schema version 1.
--
-- This file is canonical and immutable. The executable embeds these exact bytes and
-- `saml-glovebox --print-migrations` writes them. A change is a new file and a new
-- schema_version, not an edit of this one.
--
-- Install as the owner of the schema, then grant the runtime role:
--   GRANT USAGE ON SCHEMA saml_glovebox TO <role>;
--   GRANT SELECT ON saml_glovebox.schema_version TO <role>;
--   GRANT SELECT, INSERT, DELETE ON saml_glovebox.replay TO <role>;
--   GRANT EXECUTE ON FUNCTION saml_glovebox.lock_replay_v1(text, jsonb) TO <role>;
--
-- The gate calls saml_glovebox.lock_replay_v1(namespace, entries) in the same transaction as
-- the login, with the `replay` array of response.verify. A count lower than the array
-- means that an assertion was already used: the exception aborts the statement and the
-- gate refuses the login.

CREATE SCHEMA IF NOT EXISTS saml_glovebox;

CREATE TABLE IF NOT EXISTS saml_glovebox.replay (
    namespace text NOT NULL,
    replay_key bytea NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (namespace, replay_key)
);

CREATE INDEX IF NOT EXISTS saml_glovebox_replay_expires_at_idx ON saml_glovebox.replay (expires_at);

-- The gate checks this row against process.info.replay.schema_version and refuses to
-- start on a mismatch. The row is monotonic: a later migration can only raise it.
CREATE TABLE IF NOT EXISTS saml_glovebox.schema_version (
    component text PRIMARY KEY,
    version integer NOT NULL
);

INSERT INTO saml_glovebox.schema_version (component, version)
VALUES ('replay', 1)
ON CONFLICT (component) DO UPDATE
SET version = GREATEST(saml_glovebox.schema_version.version, EXCLUDED.version);

CREATE OR REPLACE FUNCTION saml_glovebox.lock_replay_v1(p_namespace text, p_entries jsonb)
RETURNS integer
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, saml_glovebox
AS $$
DECLARE
    v_count integer;
    v_inserted integer;
    v_now_ms bigint;
BEGIN
    IF p_namespace IS NULL OR p_namespace = '' OR char_length(p_namespace) > 128 THEN
        RAISE EXCEPTION 'replay namespace must have 1 to 128 characters'
            USING ERRCODE = '22023';
    END IF;

    IF p_entries IS NULL OR jsonb_typeof(p_entries) IS DISTINCT FROM 'array' THEN
        RAISE EXCEPTION 'replay entries must be a JSON array'
            USING ERRCODE = '22023';
    END IF;

    v_count := jsonb_array_length(p_entries);
    IF v_count > 256 THEN
        RAISE EXCEPTION 'too many replay entries: %', v_count
            USING ERRCODE = '54000';
    END IF;

    v_now_ms := floor(extract(epoch FROM statement_timestamp()) * 1000)::bigint;

    IF EXISTS (
        SELECT 1
        FROM jsonb_array_elements(p_entries) AS entry(value)
        WHERE jsonb_typeof(entry.value) <> 'object'
           OR jsonb_typeof(entry.value->'replay_key') IS DISTINCT FROM 'string'
           OR jsonb_typeof(entry.value->'expires_at_ms') IS DISTINCT FROM 'number'
           OR length(entry.value->>'replay_key') <> 64
           OR length(entry.value->>'expires_at_ms') > 19
           OR (entry.value->>'replay_key') !~ '^[0-9a-f]{64}$'
           OR (entry.value->>'expires_at_ms') !~ '^[0-9]+$'
           OR (entry.value - 'replay_key' - 'expires_at_ms') <> '{}'::jsonb
           -- The SAML time parser stops at year 9999. This bound also keeps the
           -- conversion to timestamptz from overflowing for a gate bug.
           OR (CASE
                   WHEN (entry.value->>'expires_at_ms') ~ '^[0-9]+$'
                   THEN (entry.value->>'expires_at_ms')::numeric > 253402300800000
                        OR (entry.value->>'expires_at_ms')::numeric <= v_now_ms
                   ELSE true
               END)
    ) THEN
        RAISE EXCEPTION 'a replay entry is not valid'
            USING ERRCODE = '22023';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM jsonb_array_elements(p_entries) AS entry(value)
        GROUP BY entry.value->>'replay_key'
        HAVING count(*) > 1
    ) THEN
        RAISE EXCEPTION 'a replay key is in the entries more than one time'
            USING ERRCODE = '22023';
    END IF;

    INSERT INTO saml_glovebox.replay (namespace, replay_key, expires_at)
    SELECT p_namespace,
           decode(entry.value->>'replay_key', 'hex'),
           to_timestamp(0)
               + ((entry.value->>'expires_at_ms')::bigint::double precision)
                 * interval '1 millisecond'
    FROM jsonb_array_elements(p_entries) AS entry(value)
    ON CONFLICT DO NOTHING;

    GET DIAGNOSTICS v_inserted = ROW_COUNT;
    IF v_inserted <> v_count THEN
        RAISE EXCEPTION 'replay: an assertion was already used'
            USING ERRCODE = 'P0001';
    END IF;

    RETURN v_inserted;
END;
$$;

REVOKE ALL ON SCHEMA saml_glovebox FROM PUBLIC;
REVOKE ALL ON TABLE saml_glovebox.schema_version FROM PUBLIC;
REVOKE ALL ON TABLE saml_glovebox.replay FROM PUBLIC;
REVOKE ALL ON FUNCTION saml_glovebox.lock_replay_v1(text, jsonb) FROM PUBLIC;
