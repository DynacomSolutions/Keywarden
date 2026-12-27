# Approval token specification (draft)

The `keywarden-token` crate supports legacy version 1 and request-bound T3 SSH version 2. Each issuer and verifier must pass the applicable shared vectors in CI.

## 1. Purpose

An approval token proves that an owner allowed one specific access. The agent carries the token. The broker and the signer check it offline. No call to the issuer is on the request path.

## 2. Format

- The token is a PASETO v4.public token (Ed25519 signature).
- The footer holds a JSON object with the key ID: `{"kid":"<id>"}`. A verifier rejects a footer that has any other field.
- The payload is a JSON object. The claims are below.
- A verifier rejects a token with any other PASETO version or purpose.
- The implicit assertion is empty in both claim versions. The deployment ID is in `aud` (see section 3).

## 3. Claims

| Claim | Type | Meaning |
|---|---|---|
| `iss` | string | The ID of the issuer, for example `approval-service` or `break-glass`. The verifier checks it against the trusted key list (section 5). |
| `aud` | string | Must be `keywarden:<deployment id>`. A verifier accepts only its own deployment ID. |
| `kind` | string | `ssh`, `ssh-extend`, `ssh-amend`, `db-read`, `cloudwarden-secret` or `gws-token`. |
| `pod` | string | The unique ID of the agent pod that may use the token. For SSH kinds, 1 to 128 characters matching `[A-Za-z0-9._:-]`. |
| `session` | string | The agent session that asked for the access. For SSH kinds, 1 to 128 characters matching `[A-Za-z0-9._:-]`. |
| `nodes` | array of string | Required for SSH kinds only. The nodes that the owner approved. At least one. Each name is unique and uses 1 to 128 characters matching `[A-Za-z0-9._:-]` (the `+`-joined certificate key ID `n=` field is also capped at 128 characters). |
| `minutes` | integer | The life of the grant in minutes. At least 1 for `ssh`, `ssh-extend`, `db-read`, `cloudwarden-secret` and `gws-token`. Must be 0 for `ssh-amend`. The limits are in section 4. |
| `jti` | string | Single-use nonce. Between 22 and 128 URL-safe ASCII characters (`[A-Za-z0-9_-]`). Issuers generate it at random or derive it from a T3 SSH decision. |
| `iat` | string | Issuance time or the original T3 SSH decision time. |
| `exp` | string | Ten minutes after `iat` for standard tokens. T3 SSH tokens can expire sooner. |
| `approver` | string | The ID of the owner who approved. |
| `version` | integer | The token specification version. `1` for standard approvals. `2` for request-bound T3 SSH approvals. |
| `key` | string | Optional. The SHA-256 fingerprint of the agent public key. Use it when the agent makes the key before it asks. A verifier that finds `key` rejects a request with another key. |
| `tenant` | string | Required for `db-read` only. The target database tenant name. |
| `secret` | string | Required for `cloudwarden-secret` only. The approved secret reference. |
| `account` | string | Required for `gws-token` only. The target Google Workspace account. |
| `scope` | string | Required for `gws-token` only. Either `readonly` or `readwrite`. |
| `request_id` | string | Required in v2. Absent in v1. Binds a verified [T3 SSH approval](t3-ssh-approval.md) to one request. Requires `thread_id` and `key`. |

Rules for the values:

- `iat` and `exp` are RFC 3339 strings in UTC (the PASETO registered claim format).
- A verifier rejects a token if a claim is missing, has the wrong type, or is unknown for the stated `version`.
- Version 1 allows 30 seconds of clock skew. A verifier rejects a token when `iat` is more than 30 seconds in the future. It also rejects a token when now is more than 30 seconds after `exp`.
- Version 2 supports `ssh` and `ssh-extend`. It uses whole-second timestamps and a positive lifetime of at most 600 seconds. Redemption requires `iat <= now < exp` with zero skew. The grant stays bound to its original pod and thread.

## 4. Kinds and limits

- `ssh`: a new grant for the listed nodes. The certificate life is at most 60 minutes.
- `ssh-extend`: more time for an existing grant. The nodes must equal the approved set that the signer state holds for the grant. The set can have grown by an `ssh-amend` token.
- `ssh-amend`: a node that is not in the approved set. The grant keeps its expiry. The verifier finds the grant by `pod` and `session`. A change inside the approved set and window needs no token. Removing a node never needs a token.
- `db-read`: no 60-minute cap. Any `minutes >= 1` is accepted as long as the resulting expiry fits in a valid RFC 3339 UTC timestamp. A deployment can set an optional cap with `--max-db-read-minutes` (broker) or `--max-mint-ttl-seconds` (db-gate).
  - **PostgreSQL `roAddr` isolation:** `keywarden db-gate` `--ro-addr` (`roAddr`) must point to a read-only replica or a separate database/cluster from `--minter-dsn`. If both point to the same PostgreSQL server and database, an agent query calling `SELECT pg_advisory_lock(<key>), pg_sleep(...)` shares the advisory lock namespace and can block conditional drops and mints on its own role.

The limits keep the rules of the system that Keywarden replaces:

- An `ssh` token gives at most 60 minutes.
- No expiry is later than the time of the first grant plus 240 minutes. This holds for `ssh` and for every `ssh-extend` of the same grant.
- A deployment can set other limits in its configuration. Both limits are checked by the broker and by the signer.

## 5. Keys and rotation

- Each verifier holds a short list of trusted issuer public keys. The list is indexed by `kid`. Each entry also names the `iss` value that the key may use.
- To rotate, add the new key to every verifier first. Then make the issuer use the new key.
- Remove the old key only after the last grant that it approved has ended. An `ssh` grant can live up to 240 minutes after the first grant, so keep the old `kid` for 240 minutes plus the 30 second skew (the signer needs it to check a re-sign, section 7). A `db-read` grant has no 240-minute default cap, so keep the old `kid` until all `db-read` grants signed with it have expired (or up to the configured `--max-db-read-minutes` / `--max-mint-ttl-seconds` limit if set).
- A token with an unknown `kid` is rejected.
- An owner-only command-line issuer is a second trusted issuer. It is the break-glass path when the approval service is down. Rules for it:
  - It has its own key, its own `kid` and `iss` value `break-glass`.
  - The agent host user must never be able to read the key as plain text. Use a hardware key, or a passphrase-encrypted file whose passphrase is not stored on the host.
  - The broker counts each token in `approval_tokens_total{issuer="break-glass"}`, writes an audit record and raises an info alert at each use.

## 6. Single use

The broker spends the `jti` in the same database transaction that checks the cancel table:

1. `INSERT` the `jti` into `approval_spent` with `ON CONFLICT DO NOTHING`.
2. If no row was inserted, reject the token as spent.
3. If the `jti` is in `approval_cancel`, reject the token as cancelled.
4. Commit only if both checks pass.

The signer reads no database. It enforces single use for its own node (section 7).

## 7. What the signer checks

The signer checks the token itself. It gets the token and the request from the broker. Its checks depend on the request.

**First sign** (a new grant, or an `ssh-extend` token):

1. The signature is valid for a trusted `kid` and `iss`.
2. `aud`, `kind`, `version`, and the applicable time rules in section 3 hold.
3. `pod`, the requested nodes and the requested life match the claims and the limits in section 4. For `ssh-extend`, the grant must exist in the signer state.
4. The `jti` is not in the signer state. The signer stores the token, `jti`, pod, session, key fingerprint, nodes, the first grant time and the window end in a state file. The file is readable only by the signer user (mode 0700 folder). A second first sign of the same `jti` is refused.

For v2, the signer requires the RPC `request_id` to equal the signed claim. It also checks the exact worker thread, requested duration and nodes. On an extension, the signer verifies the stored original approval and requires the same thread, pod, session, key and node set.

**Amend sign** (an `ssh-amend` token):

1. The signature is valid for a trusted `kid` and `iss`.
2. `aud`, `kind`, `version`, the skew rule and `exp` hold. Now is not after `exp` plus 30 seconds.
3. `minutes` is 0. The grant exists in the signer state for the same `pod` and `session`. The certificate expires at the window end that the state holds.
4. The key fingerprint equals the state. The requested nodes are a subset of the approved set after step 6 (the state set plus the token nodes). The token nodes are not already in the approved set.
5. The `jti` is not in the signer state.
6. The signer adds the token nodes to the approved set in the state. It stores the token and the `jti`.

**Re-sign** (an amend inside the approved set, or a renewal of the same certificate life):

1. The signature of every stored token of the grant is valid (the first token, each `ssh-extend` token and each `ssh-amend` token). The signer keeps these tokens in its state. It ignores `exp`.
2. Now is before the window end that the state holds.
3. The pod and the key fingerprint equal the state.
4. The nodes are a subset of the approved set in the state. The approved set is the union of the nodes of the first token and of every `ssh-amend` token.
5. The new certificate expires at or before the window end.

**Attestation.** The signer signs only for a node with a fresh attestation:

- The node role signs its attestation with a per-node Ed25519 key. The signer holds the list of trusted node public keys. An installer puts a node key on the list when it adds the node.
- The attestation names the node, the CA fingerprint, the time, and the results of the checks of the node role. The checks are that `sshd -T` is valid, that the revocation list is readable, and that a loopback test certificate works.
- The broker passes the signed attestation to the signer. The signer checks the node key, the age (at most 2 minutes), and that the CA fingerprint equals its own CA.
- A compromised node can forge only its own attestation. A compromised broker cannot forge any.

The signer state is local to the node. It is in a host folder on the node. The signer user owns the folder (mode 0700). The old and the new signer pod of a rollout share the folder. Each read-check-write holds an exclusive `flock` on a separate lock file in the same folder (`state.lock`). The lock file is never renamed or removed. Under the lock the signer opens the state file by path and reads it. The signer checks it and writes a temporary file with a 128-bit random suffix. The signer calls `fsync` and renames the file over the state file. Only then does the signer release the lock. On startup, the signer acquires the exclusive lock and removes any stale temporary files left by a crashed process. So two signers on one node, during a rollout, cannot both pass the same `jti` check. A restart or a rollout does not lose the state.

To keep the state file bounded without permitting replay or reopening expired grants via cross-node delegated fallback, each successful write prunes expired entries after a 300-second safety margin:

- Spent `jti` entries are kept until `spent_at + TOKEN_LIFETIME_SECONDS + 2 * token_clock_skew_seconds + 300s` (strictly past the latest time the token can verify, including early spend at `iat - skew`).
- Expired grant records (with their stored tokens and serials) are kept until `max(window_end, first_grant_at + TOKEN_LIFETIME_SECONDS + 2 * token_clock_skew_seconds + max_window_minutes) + 300s`.
- Entries with unparseable timestamps are retained fail-safe.

If the state is lost (for example the host folder is removed), the signer refuses re-signs and extends. A new grant then needs a new token. The central spend in the database still stops use of the same token on another node.

## 8. Cancel table

| Table | Who may write | Content |
|---|---|---|
| `approval_cancel` | The issuer (insert only) | `jti`, the time, the reason. |
| `approval_spent` | The broker | `jti`, the time, the grant it created. |
| `t3_ssh_decision_scope` | The broker | Request scope and the latest verified T3 owner Deny timestamp. |

Legacy cancellation inserts the `jti` into `approval_cancel`. For v2, the broker checks current owner state before it serialises redemption and signed Deny on the request scope row. A committed Deny blocks unspent approvals with `iat` at or before the Deny timestamp. The owner uses explicit revoke for active grants.

## 9. Versioning

- A new claim set gets a new `version` number.
- Verifiers accept v1 and v2. Standard issuance continues to use v1. Deploy both v2 verifiers and the cancellation store before enabling v2 issuance.
- The test vectors hold a valid token and an invalid token for each rule in this document.

## 10. Test vectors

The files in `crates/keywarden-token/vectors/` hold the trusted keys, deployment ID, signed tokens, verification times and expected results. Version 2 adds `v2-t3-ssh-approval-tokens.json` and keeps the v1 file intact. The v1 unsupported-version vector contains a v2 token without its required binding. A v2 verifier reports an invalid claim for that vector.
