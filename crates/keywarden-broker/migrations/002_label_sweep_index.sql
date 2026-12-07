-- Keywarden PostgreSQL schema (migration 002).
--
-- Partial index for the stale pod label sweep query (`list_ended_label_grants`),
-- covering only grants that carry a pod access label so the sweep avoids a full
-- table scan of `"grant"`.

CREATE INDEX IF NOT EXISTS idx_grant_label_sweep_id
    ON "grant" (id, state, updated_at, expires_at)
    WHERE kind = 'metrics-scrape' OR jsonb_exists(metadata, 'label_key');
