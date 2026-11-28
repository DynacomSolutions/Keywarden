# Approval token specification (draft)

Status: draft for version 1. No code exists yet. The `keywarden-token` crate will hold the reference code and the test vectors. The vectors will come with the first release of the crate. Every issuer and every verifier must pass them in its own CI.

## 1. Purpose

An approval token proves that an owner allowed one specific access. The agent carries the token. The broker and the signer check it offline. No call to the issuer is on the request path.

## 2. Format

- The token is a PASETO v4.public token (Ed25519 signature).
- The footer holds a JSON object with the key ID: `{"kid":"<id>"}`.
- The payload is a JSON object. The claims are below.
- A verifier rejects a token with any other PASETO version or purpose.

## 3. Claims

| Claim | Type | Meaning |
|---|---|---|
| `aud` | string | Must be `keywarden`. |
| `kind` | string | `ssh`, `ssh-extend` or `ssh-amend`. |
| `pod` | string | The unique ID of the agent pod that may use the token. |
| `session` | string | The agent session that asked for the access. |
| `nodes` | array of string | The nodes that the owner approved. At least one. |
| `minutes` | integer | The life of the certificate. Maximum 240. |
| `jti` | string | A random nonce. At least 128 bits. The broker spends it once. |
| `iat` | timestamp | When the issuer made the token. |
| `exp` | timestamp | Must equal `iat` plus 10 minutes. |
| `approver` | string | The ID of the owner who approved. |
| `version` | integer | The token specification version. Version 1 for this draft. |

A verifier rejects a token if a claim is missing, has the wrong type, or is unknown for the stated `version`. It rejects a token with a clock difference of more than 30 seconds.

## 4. Kinds

- `ssh`: a new grant for the listed nodes.
- `ssh-extend`: more time for an existing grant. The nodes stay the same.
- `ssh-amend`: a node that is not in the approved set. A change inside the approved set and window needs no token. Removing a node never needs a token.

## 5. Keys and rotation

- Each verifier holds a short list of trusted issuer public keys. The list is indexed by `kid`.
- To rotate, add the new key to every verifier first. Then make the issuer use the new key. Remove the old key after the last old token has expired (10 minutes).
- A token with an unknown `kid` is rejected.
- An owner-only command-line issuer is a second trusted issuer. It is the break-glass path when the approval service is down. It has its own key and its own `kid`.

## 6. Single use

The broker spends the `jti` in the same database transaction that checks the cancel table:

1. `INSERT` the `jti` into `approval_spent` with `ON CONFLICT DO NOTHING`.
2. If no row was inserted, reject the token as spent.
3. If the `jti` is in `approval_cancel`, reject the token as cancelled.
4. Commit only if both checks pass.

The signer checks the signature, `aud`, `kind`, `pod`, `nodes`, `minutes` and `exp` again. It does not read the database.

## 7. Cancel table

| Table | Who may write | Content |
|---|---|---|
| `approval_cancel` | The issuer (insert only) | `jti`, the time, the reason. |
| `approval_spent` | The broker | `jti`, the time, the grant it created. |

An owner Deny or Cancel after the token was issued inserts the `jti` into `approval_cancel`. A cancel before the token is spent stops it. A cancel after the spend does not stop the grant. The owner then uses revoke.

## 8. Versioning

- A new claim set gets a new `version` number.
- A verifier accepts the current version and the one before it for one release.
- The test vectors hold a valid token and an invalid token for each rule in this document.

## 9. Test vectors

The vectors will be a set of JSON files in the `keywarden-token` crate. Each file holds the keys, the token, the verification time and the expected result. Issuers and verifiers in other repositories copy the same files into their CI.
