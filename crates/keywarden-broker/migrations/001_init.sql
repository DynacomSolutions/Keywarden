-- Keywarden PostgreSQL schema (migration 001).
--
-- Creates the seven core state tables defined in ADR 0001 plus the shadow
-- mode nonce table (`shadow_approval_spent`) used during Phase A shadow runs.
--
-- Minimal issuer role grant (apply with the deployment issuer role name):
--   GRANT INSERT ON approval_cancel TO <issuer_role>;
-- The issuer role needs no other table grants.

CREATE TABLE IF NOT EXISTS approval_spent (
    jti TEXT PRIMARY KEY,
    grant_id TEXT NOT NULL,
    spent_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS approval_cancel (
    jti TEXT PRIMARY KEY,
    cancelled_at TIMESTAMPTZ NOT NULL,
    reason TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS shadow_approval_spent (
    jti TEXT PRIMARY KEY,
    grant_id TEXT NOT NULL,
    spent_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS "grant" (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (
        kind IN (
            'ssh',
            'metrics-scrape',
            'db-read',
            'cloudwarden-secret',
            'gws-token'
        )
    ),
    pod TEXT NOT NULL,
    session TEXT NOT NULL,
    principal TEXT,
    key_fingerprint TEXT,
    nodes TEXT[] NOT NULL DEFAULT '{}',
    first_grant_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    state TEXT NOT NULL,
    approver TEXT NOT NULL,
    issuer TEXT NOT NULL,
    serials BIGINT[] NOT NULL DEFAULT '{}',
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_grant_pod_session
    ON "grant" (pod, session);

CREATE INDEX IF NOT EXISTS idx_grant_active_kind
    ON "grant" (kind, state, expires_at);

CREATE TABLE IF NOT EXISTS grant_event (
    id BIGSERIAL PRIMARY KEY,
    grant_id TEXT NOT NULL REFERENCES "grant" (id),
    event_type TEXT NOT NULL,
    actor TEXT NOT NULL,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_grant_event_grant_id
    ON grant_event (grant_id, id);

CREATE TABLE IF NOT EXISTS revocation (
    id BIGSERIAL PRIMARY KEY,
    tombstone_id TEXT UNIQUE,
    serial BIGINT,
    grant_id TEXT NOT NULL,
    pod TEXT NOT NULL,
    nodes TEXT[] NOT NULL DEFAULT '{}',
    reason TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_revocation_pod
    ON revocation (pod, id);

CREATE TABLE IF NOT EXISTS node_attest (
    node TEXT PRIMARY KEY,
    token TEXT NOT NULL,
    ca_fingerprint TEXT NOT NULL,
    attested_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    sshd_config_ok BOOLEAN NOT NULL,
    revoked_keys_readable BOOLEAN NOT NULL,
    loopback_test_ok BOOLEAN NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS audit (
    id BIGSERIAL PRIMARY KEY,
    kind TEXT NOT NULL,
    action TEXT NOT NULL,
    pod TEXT,
    session TEXT,
    issuer TEXT,
    approver TEXT,
    result TEXT NOT NULL,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_kind_created
    ON audit (kind, created_at);
