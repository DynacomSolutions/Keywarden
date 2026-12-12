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
| `pod`, `session`, `thread_id` | Verified pod UID, session and original worker thread ID. |
| `request_id` | ID of the specific SSH request bound to the original prompt. Use 1 to 128 printable ASCII characters without spaces. |
| `kind` | `ssh` or `ssh-extend`. |
| `nodes`, `minutes` | Exact approved node set and duration. Node names must be unique. |
| `key_fp` | OpenSSH `SHA256:` fingerprint for the worker's Ed25519 SSH key. |
| `decided_at`, `expires_at` | Whole-second RFC 3339 UTC timestamps. Expiry is at most 600 seconds after the decision. |

Both JSON objects reject unknown fields. The encoded envelope limit is 16 KiB.

## Issue and redeem

Run this command only in the isolated issuer. Use a dedicated Keywarden signing key and pin the trusted agent-resource evidence public key as 32 bytes encoded in hex. Have the issuer supply the passphrase locally and keep it in that workload.

```sh
keywarden-issuer issue-t3-ssh \
  --key-file PATH --aud keywarden:DEPLOYMENT --evidence-key-file PATH \
  --passphrase-stdin
```

Send the passphrase line, then the evidence envelope. Close stdin after the envelope. Success emits the signed approval token on stdout and audit metadata on stderr. Errors emit no token. The optional `--audit-file` writes the standard issuer audit record.

Add the issuer public key to the broker and signer keyrings. Send the token through the existing worker `request_ssh` call with the original `request_id` and explicit `minutes`. Keep the existing worker identity and service-account token checks. Enable verified pod lineage so the broker can compare the original thread.

Redemption requires the exact pod, session, thread, key, request ID, node set and duration. An extension requires an existing grant for that worker with no delegation. The evidence expiry limits redemption. The normal SSH duration rules determine certificate expiry after redemption.

Retries derive the same `jti` from unpadded base64url encoding of SHA-256 over `keywarden:t3-ssh-nonce:v1`, a NUL byte, and the original decision ID. The broker atomically rejects a spent or cancelled nonce. Revoking an issued grant uses the existing Keywarden revoke call and publishes the certificate revocation through the existing node path.
