-- Keywarden PostgreSQL schema (migration 003).
--
-- 1. Extend the `"grant"` `kind` CHECK constraint idempotently to allow `'aws-sso-read'`.
-- 2. Partial index for active thread-scoped grant lookups (`list_active_scoped_grants`),
--    covering only active grants that carry `grant_scope` metadata.

DO $$
DECLARE
    rec RECORD;
    has_updated BOOLEAN := FALSE;
BEGIN
    FOR rec IN
        SELECT c.conname, pg_get_constraintdef(c.oid) AS def
        FROM pg_constraint c
        JOIN pg_attribute a
          ON a.attrelid = c.conrelid AND a.attnum = ANY(c.conkey)
        WHERE c.conrelid = '"grant"'::regclass
          AND c.contype = 'c'
          AND a.attname = 'kind'
    LOOP
        IF rec.conname = 'grant_kind_check' AND position('aws-sso-read' IN rec.def) > 0 THEN
            has_updated := TRUE;
        ELSE
            EXECUTE format('ALTER TABLE "grant" DROP CONSTRAINT %I', rec.conname);
        END IF;
    END LOOP;

    IF NOT has_updated THEN
        ALTER TABLE "grant"
            ADD CONSTRAINT grant_kind_check CHECK (
                kind IN (
                    'ssh',
                    'metrics-scrape',
                    'db-read',
                    'cloudwarden-secret',
                    'gws-token',
                    'aws-sso-read'
                )
            );
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_grant_active_thread_scope
    ON "grant" (kind, expires_at)
    WHERE state = 'active' AND jsonb_exists(metadata, 'grant_scope');
