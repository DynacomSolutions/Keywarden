# Decision latency (row 198.1305)

EU nodes read PostgreSQL across regions. One statement costs about 380 ms on EU and about 2 ms on HQ.
The broker now uses fewer statements per decision.

## Changes

| Path | Before | After (cold cache) | After (warm cache) |
|---|---|---|---|
| Issue, 6 nodes | 11 statements | 4 | 3 |
| Extend, 6 nodes | 11 statements | 4 | 3 |
| `revoke_access`, one grant | 4 statements | 2 | 2 |
| `revoke` spool flush, per tombstone | 2 statements | 1 | 1 |

- `Store::get_node_attestations` reads all nodes with one `WHERE node = ANY($1)` query.
- The grant read runs at the same time as the attestation read. The broker reports the grant read error only after the attestation and token checks, as before.
- `Store::write_grant_change` writes the grant row, the lifecycle event and the audit entry in one statement (data-modifying CTEs). The three parts commit together or not at all.
- `Store::apply_revocation` revokes the grants and records the tombstone in one statement. It stays idempotent per `tombstone_id`.
- Other drivers keep working: all three methods have default implementations that call the old per-record methods.

## Attestation cache

Flag: `--attestation-cache-seconds <n>` (default 15, `0` disables).

Safety argument:

1. The effective lifetime is `min(flag, attestation_max_age_seconds)`. The default max age is 120 s. A cache entry is never older than one freshness window.
2. A cached record is used only if it still passes `expires_at >= now` and all three readiness flags at the time of use. An expired record is never served, even inside the cache lifetime.
3. Only ready, unexpired records enter the cache. Missing, expired or unready records are always read again, so a denial is never cached and a fix applies at once.
4. `submit_attestation` removes the cached copy of the node, so a new attestation applies at once on the same broker.
5. The signer verifies every attestation token again (signature, CA, age, readiness flags) before it signs. The cache cannot make the signer accept a token that it would reject.
6. The `submit_attestation` path rejects an attestation with a false readiness flag. A node cannot store a "not ready" record. A node becomes not ready only when its last good record expires. Expiry is in point 2.

Worst case: another broker instance stores a new record for a node. This broker keeps the older ready record for at most the cache lifetime (15 s). The signer accepts that older token anyway for up to 120 s from its timestamp. The cache does not widen the existing window.

## Tests

`crates/keywarden-broker/tests/decision_latency.rs` runs the same service code with a counting store.
It covers an exhaustive table of 216 attestation combinations, the cache rules and the statement counts.
