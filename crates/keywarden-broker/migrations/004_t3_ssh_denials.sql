-- Denials and v2 redemption serialise on the row for the original SSH request.
CREATE TABLE IF NOT EXISTS t3_ssh_decision_scope (
    scope TEXT PRIMARY KEY,
    denied_at TIMESTAMPTZ
);
