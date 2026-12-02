# Keywarden

Keywarden gives AI agents short-lived SSH access to cluster nodes. An owner approves each request. Keywarden then signs a short-lived SSH certificate. It ends the access when the time runs out, or when the agent or the owner revokes it.

Status: Phase 1 workspace scaffold and `keywarden-token` v1 crate implemented. The first document is [ADR 0001](docs/adr/0001-separate-daemon-postgres-signed-approvals.md).

## Components

| Part | Kind | Job |
|---|---|---|
| `keywarden` | One static Rust binary | Runs in one of three roles: `broker`, `signer` or `node`. |
| `keywarden-mcp` | MCP (stdio) server and ACP tool | Lets a chat client request access, show approval and status cards, and revoke a grant. |
| `keywarden-token` | Rust crate | Defines the approval token, checks it, and holds the shared test vectors. |
| `keywarden-issuer` | Owner CLI binary and crate | Encrypts a break-glass signing key at rest, mints audited approval tokens, checks tokens offline, and builds cancel records. |

The three roles of `keywarden`:

- `broker` takes requests from agents, checks the approval token, keeps state in PostgreSQL, and asks the signer for a certificate.
- `signer` holds the CA key. It runs as its own process with its own user ID and no network. It checks the approval token again before it signs.
- `node` runs on each SSH host next to `sshd`. It answers the principals command, ends expired sessions, keeps the revocation list, and proves that the node trusts the current CA.

## Design in short

- Targets without a node daemon are configured as [static targets](docs/static-targets.md).
- An owner or an approval service issues a signed, single-use approval token (PASETO v4.public). See [the token specification](docs/approval-token.md).
- The agent presents the token. The broker and the signer check it offline. The broker spends its nonce once in the database.
- A revoke needs no approval and no database. It works when the approval service or the database is down.
- The database is PostgreSQL behind a `Store` trait. Another store can follow if it passes the same contract tests.

## Licence

Apache-2.0. See [LICENSE](LICENSE).
