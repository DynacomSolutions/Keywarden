# T3 owner approval for SSH

The agent-resource broker reads the original T3 owner response from its trusted source. Keywarden verifies a signed record of that decision and issues a request-bound approval token.

## Evidence from agent-resource

- Authenticate the requesting worker pod and resolve its session and original T3 thread from trusted metadata.
- Find the original runtime request and selected option in trusted T3 records. Require a current, verified owner-client response on that worker's request.
- Use the SSH scope bound to that original prompt. Check the request ID, operation, node set, duration and SSH key fingerprint against that scope before signing.
- Keep the original decision ID stable across readers, relays and retries. Use the same ID for all representations of one T3 response.
- When Go and Keywarden both serve SSH, use the existing shared approval ledger to prevent the same decision from authorising both routes.

Pass one JSON object with `payload` and `signature` fields. Each field uses unpadded base64url. The Ed25519 signature covers the ASCII bytes `keywarden:t3-ssh-decision:v1`, one NUL byte, and the exact decoded payload bytes. The payload is a UTF-8 JSON object with these fields.

| Field | Value |
| --- | --- |
| `aud` | Keywarden audience, such as `keywarden:production`. |
| `decision_id` | Globally unique original T3 response ID. Use printable ASCII without spaces. |
| `command_id` | Original resolving T3 command ID. An owner-client ID is a bare lowercase UUIDv4. |
| `decision` | `allow` or `deny`. Only `allow` can issue a token. |
| `approver` | Owner ID from the trusted decision. |
| `pod`, `session`, `thread_id` | Verified pod UID, session and original worker thread ID. Each value uses 1 to 128 characters matching `[A-Za-z0-9._:-]`. |
| `request_id` | ID of the specific SSH request bound to the original prompt. Use 1 to 128 characters matching `[A-Za-z0-9._:-]`. |
| `kind` | `ssh` or `ssh-extend`. |
| `nodes`, `minutes` | Exact approved node set and duration. Each node name is unique and uses 1 to 128 characters matching `[A-Za-z0-9._:-]` (the `+`-joined node list in certificate key IDs is also capped at 128 characters). |
| `key_fp` | OpenSSH `SHA256:` fingerprint for the worker's Ed25519 SSH key. |
| `decided_at`, `expires_at` | Whole-second RFC 3339 UTC timestamps. Expiry is at most 600 seconds after the decision. |

Both JSON objects reject unknown fields. The encoded envelope limit is 16 KiB.

## Issue and redeem v2

Build the `keywarden-issuer` binary from the workspace package of the same name. Run this subcommand only in the isolated issuer. Use a dedicated Keywarden signing key and pin the trusted agent-resource evidence public key as 32 bytes encoded in hex. Have the issuer supply the passphrase locally and keep it in that workload.

```sh
keywarden-issuer issue-t3-ssh \
  --key-file PATH --aud keywarden:DEPLOYMENT --evidence-key-file PATH \
  --passphrase-stdin
```

Send the passphrase line, then the evidence envelope. Close stdin after the envelope. Success emits the signed approval token on stdout and audit metadata on stderr. Errors emit no token. The optional `--audit-file` writes the standard issuer audit record.

Add the issuer public key to the broker and signer keyrings. Send the token through the existing worker `request_ssh` call with the original `request_id` and explicit `minutes`. Keep the existing worker identity and service-account token checks. Enable verified pod lineage so the broker can compare the original thread.

Redemption requires the exact pod, session, thread, key, request ID, node set and duration. Extensions require the same verified owner thread, key and nodes as the original grant. Re-sign and extension read fresh trusted pod lineage. Evidence expiry limits redemption.

Retries derive the same `jti` from unpadded base64url encoding of SHA-256 over `keywarden:t3-ssh-nonce:v1`, a NUL byte, and the original decision ID. The broker spends the nonce once across replicas.

## Cancel unspent approvals

A later Deny comes from a distinct original T3 card and owner command. Sign it with the same envelope format. Preserve the SSH request ID, worker identity, kind, nodes, duration and key. Use the actual Deny timestamp.

Start the broker with PostgreSQL, `--kube-pod-lineage`, `--require-sa-token` and all three cancellation flags. The projected token supplies the verified pod name and namespace.

- `--t3-ssh-cancel-socket /run/keywarden-t3-approval/cancel.sock`
- `--t3-ssh-cancel-peer-uid UID`
- `--t3-ssh-evidence-key-file PATH`

Mount the private directory only into the broker and trusted producer. For a root broker and non-root producer, provision it as `root:<producer GID>` with mode `2750`. The per-pod socket inherits that GID and has mode `0660`. The listener checks the producer's exact host-visible UID through `SO_PEERCRED`. The configured path is an atomic link to the current per-pod socket.

Write one newline-terminated JSON request and read one response.

```json
{"op":"cancel_t3_ssh","evidence":{"payload":"…","signature":"…"}}
```

The broker returns `{"ok":true,"cancelled":true}` after the Deny commits. The acknowledgement covers unspent approvals for the exact request and scope through the Deny timestamp. Retries reuse the same signed evidence while it is fresh. A later Allow with a strictly greater timestamp can redeem. When redemption wins the race, the approval remains spent and the acknowledgement has the same shape. Use the existing grant revoke operation to revoke issued access and publish certificate revocations.

## Check current owner state

Configure `--t3-ssh-check-socket /run/agent-resource-t3-approval/check.sock` and `--t3-ssh-check-peer-uid UID` with the cancellation flags. Mount the check socket only for the broker and the trusted producer. The broker pins the producer's exact host-visible UID.

After verifying the v2 token, exact request and current worker lineage, the broker sends one newline-terminated request.

```json
{"op":"check_t3_ssh","pod":"…","request_id":"…","jti":"…"}
```

The producer reads authoritative owner decision state for that pod and request. It derives the nonce from the original decision ID and compares it with the signed `jti`. Return `{"ok":true,"allowed":true}` only when that decision still authorises access.

The broker requires that exact positive result within two seconds, then checks expiry again. PostgreSQL checks expiry after it locks the request scope row and enforces the committed Deny in the same statement as the nonce spend. Legacy v1 redemption uses its existing path.

## Rollout and six-hour leases

1. Apply the PostgreSQL migration and provision both private socket directories. Pin the evidence public key in the issuer and each broker. Deploy the authoritative check producer.
2. Roll out the v2 signer and broker, including pod lineage, the private socket settings and the new issuer public key. Wait for old broker and signer pods to retire.
3. Enable the producer and isolated `issue-t3-ssh` entry point after all consumers accept v2 and the producer can commit Denies. During rollback, pause v2 issuance and retain compatible verifiers and cancellation through the lifetime of existing v2 approvals and grants.

Older signers can omit the approval version when they rewrite shared state. The new signer verifies the original signed approval to recover a missing version. Keep its issuer public key available for the grant lifetime.

Existing six-hour leases need a durable, revocable entitlement and a renewal protocol. Store the original worker, approved scope and absolute lease deadline. Keep the 60-minute certificate limit. Issue replacements with fresh worker lineage and a lifetime capped by the remaining lease, with explicit revocation covering every live certificate. The default 240-minute Keywarden grant window cannot represent a six-hour lease through ordinary extensions. Keep six-hour leases on the existing Go path until Keywarden supports those renewal semantics.
