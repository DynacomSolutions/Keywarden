-- Index on revocation(created_at) to bound retention pruning of expired tombstones.
CREATE INDEX IF NOT EXISTS idx_revocation_created_at
    ON revocation (created_at);
