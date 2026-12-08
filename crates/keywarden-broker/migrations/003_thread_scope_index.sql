-- Keywarden PostgreSQL schema (migration 003).
--
-- Partial index for active thread-scoped grant lookups (`list_active_scoped_grants`),
-- covering only active grants that carry `grant_scope` metadata.

CREATE INDEX IF NOT EXISTS idx_grant_active_thread_scope
    ON "grant" (kind, expires_at)
    WHERE state = 'active' AND jsonb_exists(metadata, 'grant_scope');
