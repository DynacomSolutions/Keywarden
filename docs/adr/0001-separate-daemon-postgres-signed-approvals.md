# ADR 0001: A separate daemon, PostgreSQL state and signed approvals

Status: accepted, 28 November 2026.

## 1. Context

An agent that runs in a container sometimes needs a shell on a cluster node. The current system has these parts:

- A broker in Go that issues the access.
- A CA signer that signs SSH certificates.
- A Python program on each node that answers `sshd` and ends expired sessions.
- Kubernetes objects that hold the state: a pod annotation, a pod label and one Lease for each spent approval.
- A read of the approval answer from the database of another application.

Six faults came from this design:

1. A node was offered although its `sshd` did not trust the CA.
2. The read of the approval answer was unreliable.
3. A change of the node list needed a revoke and a new approval.
4. Agent pods could not reach the broker after a network policy change.
5. A revoke was refused because a precondition failed.
6. Approvals were refused because an event table that the broker read was empty.

The system holds the CA key. It is also the emergency path to a node. So it must be small, easy to review and independent of the applications around it.

## 2. Decision

Build Keywarden as a separate project. It has these parts:

- One static Rust binary, `keywarden`, with three roles: `broker`, `signer` and `node`.
- `keywarden-mcp`: an MCP (stdio) server and ACP tool. It lets chat clients show approval and status cards.
- `keywarden-token`: a crate that defines the approval token and holds the test vectors.

The main choices:

1. **Separate daemon.** Keywarden does not run inside an approval or chat application. That application only issues approvals.
2. **Per-node placement.** The `broker` and the `signer` run on each node. The `node` role runs on the host next to `sshd`. Agent pods call the daemon on their own node over a node-local unix socket.
3. **PostgreSQL state.** The store is PostgreSQL behind a `Store` trait. The tables are `approval_spent`, `approval_cancel`, `grant`, `grant_event` (append only), `revocation`, `node_attest` and `audit`.
4. **Signed approvals.** An approval is a PASETO v4.public token. The owner side signs it. The broker and the signer check it offline. The broker spends its nonce once. See [the token specification](../approval-token.md).
5. **Small signer.** The signer is its own process and has its own user ID. It has no network (seccomp allows only `AF_UNIX`). It checks `SO_PEERCRED` on every connection. It has no database or cluster credentials. Its code is under 1500 lines.
6. **Orchestrator keeps only enforcement.** The cluster keeps only the per-node pod labels that a network policy selects. The daemon sets them from the database.

### Rules that stay from the current system

- The certificate principal is `agent-<10 hex>`.
- Only ed25519 keys are accepted.
- The maximum life is 240 minutes.
- The signer signs only for nodes that are in the token and are attested.

### The node role

The `node` role replaces the Python program. It does these jobs:

- It answers the user database queries and the principals command of `sshd`.
- It ends the sessions of expired certificates.
- It keeps the revocation list (`RevokedKeys`).
- It attests the node every minute. The attestation proves that `sshd -T` is valid, that the live `TrustedUserCAKeys` fingerprint equals the current CA, and that a loopback test certificate works. The record has a 2 minute time to live.

## 3. Alternatives considered

| Option | Why not |
|---|---|
| Integrate into an approval or chat application | The CA key would sit next to a large, fast-moving code base. A release or a crash of that application would also stop revoke. The node side must run as root on each node in any case. |
| A D1-like SQLite store over Raft | The write path has no proven conditional-write contract yet. Transactions are weaker. Revocations would need polling. It can come later as a second `Store` driver after it passes the same contract tests. |
| Kubernetes objects as the store | One Lease for each approval gives no query and no audit. A role cannot limit access by Lease name. The grant annotation and the ledger are two writes, so they need takeover logic. |
| One central service | It adds a hop, a selector and a network policy on the request path. It also makes access depend on one pod. |

## 4. Consequences

- Revoke, open sessions and reaping work when the approval service or the database is down.
- A new approval needs the approval service (or the owner command-line issuer) and the database. Both fail closed.
- The CA key stays on each node that runs a signer. A root break-in on a node still exposes that key. The token check in the signer limits what a broker break-in can do.
- The approval signing key becomes a new root of trust. It must be isolated and must have a rotation plan.
- The project needs its own release and test pipeline. It is small and slow to change on purpose.

## 5. Security model

| Asset | Protection |
|---|---|
| CA private key | Only the signer reads it. The signer has no network, a 0750 socket folder, and an `SO_PEERCRED` check. |
| Approval signing key | Held by the issuer side only. Verifiers hold the public key. Keys are listed by `kid`. |
| Grant data | The broker writes it. A node changes only its own attestation. |
| Spent nonces | One `INSERT ... ON CONFLICT DO NOTHING` in the same transaction as the cancel check. |

Rules:

- The signer checks the token itself. A broker break-in cannot make a certificate that no owner approved.
- A process that runs as a normal host user cannot forge an approval. It cannot read the signing key.
- The socket for agent pods is a hostPath folder. The daemon maps the peer process to its pod and pod user ID. The projected service-account token is a second check.
- The break-glass issuer is an owner-only command-line tool with its own key. It is a bridge until the approval service issues tokens. It is not a permanent second path.

## 6. Failure modes

| Event | Result |
|---|---|
| Approval service down, issue or extend | A token that was issued before still works until it expires (10 minutes). No new approval is possible. The owner command-line issuer can make one. |
| Approval service down, revoke | Works. Revoke needs no approval. |
| Approval service down, open sessions | Continue until expiry. The node role then ends them. |
| Database down, issue or extend | Fails closed with a retryable 503. |
| Database down, revoke | Works on the node. The daemon removes the label, adds the serial to the local revocation list and ends the sessions. The tombstone goes to a local spool. The daemon retries it and raises an alert. |
| Daemon down on one node | Only that node returns 503. Other nodes work. Open sessions continue until expiry. |
| Signer down on one node | No new certificate on that node. Revoke still works. |
| A node loses CA trust | The attestation expires after 2 minutes. The node is not offered and not signed. |

## 7. Efficiency targets

Measured against the current Go and Python system. The targets are for each node.

| Measure | Target |
|---|---|
| Memory (RSS), all parts | At most 12 MiB. The daemon at most 8 MiB, the signer at most 3 MiB. |
| CPU at idle | At most 1m (one millicore). |
| API LIST calls at idle | Zero. Use one watch and timers at the exact expiry. |
| `healthz` p99 | Under 1 ms. |
| Sign call p99 | Under 2 ms. |
| Issue p99 | Under 60 ms on a local network. Under 500 ms on a node across a wide-area link. |
| Principals command p99 | Under 5 ms. |
| Binary | Static musl, under 15 MB. |
| Metrics | A latency histogram for every request kind from the first release. |

## 8. The six faults and how each becomes impossible

| Fault | How the design removes it |
|---|---|
| 1. A node offered without CA trust | The node role writes an attestation every minute. The broker offers a node, and the signer signs for it, only when the attestation is fresh and names the current CA. The node list in the configuration is an upper bound, not the truth. |
| 2. Unreliable read of the approval | There is no read of another system. The token is checked offline. The only remote call is one database write. |
| 3. A node change needs a revoke | An `ssh-amend` change inside the approved node set and window signs the same key again with no new approval. Removing a node never needs approval. A node outside the set needs an `ssh-amend` token, never a revoke. |
| 4. Pods cannot reach the broker | Pods use the node-local socket. No Service, selector or network policy is on the path. Each agent pod runs a start-up self-test and a canary that connect and call `status`. A failure fails readiness and raises an alert. |
| 5. Revoke refused | Revoke has no approval, no version check and no database on its path. Any node daemon accepts it for its caller pod. It is idempotent. A test runs it with the approval service and PostgreSQL stopped. |
| 6. Empty event table | There is no foreign event table. The contract is the token specification with test vectors that run in both CIs. The daemon exports `approval_tokens_total{result}`. An alert fires when valid tokens fall to zero while requests arrive. |

## 9. Migration of an existing deployment

A deployment with a Go broker and a Python node provider moves without downtime:

1. Keep the same CA key and the same `TrustedUserCAKeys`. Certificates from both systems are valid during the whole move.
2. Shadow phase: Keywarden runs beside the old broker on every node. It decides on a copy of each request but does not sign. A metric compares the decisions. The gate is one week with no unexplained difference.
3. Cutover phase: move one node at a time. A per-node flag switches the principals command and the pod socket. The gate for each node is a canary login, a revoke test and 24 hours without error.
4. Rollback: flip the per-node flag back. The old parts stay installed until the end.
5. Removal phase: after all nodes run one week without error, remove the old parts.
