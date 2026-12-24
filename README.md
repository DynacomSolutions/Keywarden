# Keywarden

Keywarden gives AI agents short-lived access to cluster nodes and gated resources. An owner approves each request. Keywarden then signs a short-lived SSH certificate or opens a gated resource session. It ends the access when the time runs out, or when the agent pod revokes its grant.

Status: Multi-crate production workspace implementing `keywarden` (`broker`, `signer`, `node`, `db-gate`, `secrets-gate`, `gws-gate`, `aws-gate`), `keywarden-token`, `keywarden-issuer`, and `keywarden-mcp`. The architecture decision record is [ADR 0001](docs/adr/0001-separate-daemon-postgres-signed-approvals.md).

## Components

| Part | Kind | Job |
|---|---|---|
| `keywarden` | One static Rust binary | Runs in one of seven roles: `broker`, `signer`, `node`, `db-gate`, `secrets-gate`, `gws-gate`, or `aws-gate`. |
| `keywarden-broker` | Rust crate | Handles agent requests, checks approval tokens, keeps state in PostgreSQL, and talks to the signer and resource gates. |
| `keywarden-signer` | Rust crate | Holds the CA key in an isolated process with no network and checks approval tokens before signing. |
| `keywarden-node` | Rust crate | Runs on each SSH host next to `sshd`, answers the principals command, ends expired sessions, keeps the KRL, and attests CA trust. |
| `keywarden-db-gate` | Rust crate | Mints short-lived read-only PostgreSQL roles, runs bounded read-only queries, and sweeps expired roles. |
| `keywarden-secrets-gate` | Rust crate | Proxies approved short-lived secret reads behind a rate-limited Unix socket. |
| `keywarden-gws-gate` | Rust crate | Exchanges approved short-lived Google Workspace tokens behind a Unix socket. |
| `keywarden-aws-gate` | Rust crate | Proxies approved short-lived AWS SSO credentials behind a Unix socket. |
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

## Broker hardening

- The SSH principal and the SSH user are `agent-` plus the first 10 hex characters of the SHA-256 hash of the pod UID. The broker and the signer both compute it again and refuse any other value. See `keywarden_token::derive_principal`.
- The broker closes the agent socket after one request. One pod may hold at most 8 connections at a time, inside the global limit of 128.
- The broker refuses a peer when the kernel has no `SO_PEERPIDFD` (Linux 6.5 or later). It has no PID-based fallback.
- `--require-sa-token --sa-audience <aud> --allowed-namespace <ns>` makes the broker check the projected service-account token of each caller with the Kubernetes `TokenReview` API. The token must name the same pod UID as the cgroup of the peer, and its namespace must be on the allow list.
- `--enter-host-cgroup-ns` joins the cgroup namespace of PID 1 at start. Use it when the broker runs in a pod with `hostPID: true` and `CAP_SYS_ADMIN`. A private pod cgroup namespace shows relative cgroup paths, and the pod UID cannot be read from them.
- `--ssh-label-prefix <prefix>` opens the network for each SSH grant. The broker sets the label `<prefix>-<node>=granted` for each node of the grant on every pod that uses it, and a NetworkPolicy that selects the label lets the pod reach SSH on that node. The labels go when the grant ends.
  - It needs `--kube-pod-labeler` and `--require-sa-token`, because the token gives the verified pod name. A pod without one is refused before its approval is spent.
  - `--ssh-owner-label <key>=<value>` adds one label that marks every pod with such a grant.
  - A label that cannot be set does not cost the approval. The pod gets its certificate, and `keywarden_ssh_labels_total{result="error"}` counts the failure. Every minute the broker sets the labels of all active grants again, so a missing label comes back.
  - The broker tries to remove the labels of a grant for 6 hours after its end. Remove them by hand if the Kubernetes API was away for longer.
  - Before you switch `--kube-pod-labeler` off, remove the two `--ssh-*` options and wait until every SSH grant has ended. Without it the broker cannot remove the labels that are left.
  - [Static targets](docs/static-targets.md) get no label.
- The default `--node-socket` is `/run/keywarden-node/node.sock`. Keep it outside the socket folder that agent pods can read.

## Licence

Apache-2.0. See [LICENSE](LICENSE).
