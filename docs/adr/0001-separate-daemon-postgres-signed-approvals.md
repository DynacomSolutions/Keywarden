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

- One static Rust binary, `keywarden`, with seven roles: `broker`, `signer`, `node`, `db-gate`, `secrets-gate`, `gws-gate`, and `aws-gate`.
- `keywarden-mcp`: an MCP (stdio) server and ACP tool. It lets chat clients show approval and status cards.
- `keywarden-token`: a crate that defines the approval token and holds the test vectors.

The main choices:

1. **Separate daemon.** Keywarden does not run inside an approval or chat application. That application only issues approvals.
2. **Per-node placement.** The `broker` and the `signer` run on each node. The `node` role runs on the host next to `sshd`. Agent pods call the daemon on their own node over a node-local unix socket. The `node` role does not call the database. It talks only to the daemon on its own node, over a unix socket that only root can use. The daemon writes the node attestation and reads the revocations for it.
3. **PostgreSQL state.** The store is PostgreSQL behind a `Store` trait. The tables are `approval_spent`, `approval_cancel`, `grant`, `grant_event` (append only), `revocation`, `node_attest` and `audit`.
4. **Signed approvals.** An approval is a PASETO v4.public token. The owner side signs it. The broker and the signer check it offline. The broker spends its nonce once. See [the token specification](../approval-token.md). Section 7 of the specification lists what the signer checks for a first sign, an amend sign and a re-sign after the token has expired.
5. **Small signer.** The signer is its own process and has its own user ID. It has no network (seccomp allows only `AF_UNIX`). It checks `SO_PEERCRED` on every connection. It has no database or cluster credentials. Its code is under 1500 lines.
6. **Orchestrator keeps only enforcement.** The cluster keeps only the per-node pod labels that a network policy selects. The daemon sets them from the database.

### Rules that stay from the current system

- The certificate principal is `agent-<10 hex>`.
- Only ed25519 keys are accepted.
- A new grant lasts at most 60 minutes. No expiry is later than the first grant plus 240 minutes, also after an extension.
- The signer signs only for nodes in the approved set of the grant (specification, section 7) that have a fresh, signed attestation.

### The node role

The `node` role replaces the Python program. It does these jobs:

- It answers the user database queries and the principals command of `sshd`.
- It ends the sessions of expired certificates.
- It keeps the revocation list (`RevokedKeys`). The `sshd` setting is only inside the match block for agent users, so a bad list never locks out other users. An empty valid list exists before the `sshd` configuration names it. The `node` role replaces the list with an atomic rename and keeps the `sshd -t` check before each reload.
- It attests the node every minute. The attestation proves that `sshd -T` is valid, that the live `TrustedUserCAKeys` fingerprint equals the current CA, that the revocation list is readable, and that a loopback test certificate works. The `node` role signs the attestation with a per-node key. The signer holds the list of trusted node keys. The record has a 2 minute time to live.
- It reads the `revocation` table (through the daemon) after the last id that it applied. It does this at each reconnect and each minute, so a missed notification is never lost.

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

- The signer checks the token itself. A broker break-in cannot make a certificate that no owner approved. The signer also keeps a state file (owner only, in a host folder, locked with a separate lock file and replaced by an atomic rename, so it survives a rollout) so that a token is used once for a first sign and a re-sign stays inside the approved window. The signer trusts attestations only when a trusted node key signed them.
- A process that runs as a normal host user cannot forge an approval. It cannot read the signing key.
- The socket for agent pods is a hostPath folder. The folder is mounted read-only into agent pods, because a connect needs no write access. The daemon needs the host process view. It reads the peer with `SO_PEERPIDFD` (or a pidfd plus a second check of the process ID) before it reads the cgroup, so a reused process ID cannot give a wrong pod. It maps the peer process to its pod and pod user ID. The projected service-account token is a second check. A security review must cover this mapping.
- The break-glass issuer is an owner-only command-line tool with its own key. It is a bridge until the approval service issues tokens. It is not a permanent second path. The agent host user must never be able to read its key as plain text. Use a hardware key, or a passphrase-encrypted file whose passphrase is not stored on the host. Each use is counted, audited and raises an info alert.

## 6. Failure modes

| Event | Result |
|---|---|
| Approval service down, issue or extend | A token that was issued before still works until it expires (10 minutes). No new approval is possible. The owner command-line issuer can make one. |
| Approval service down, revoke | Works. Revoke needs no approval. |
| Approval service down, open sessions | Continue until expiry. The node role then ends them. |
| Database down, issue or extend | Fails closed with a retryable 503. |
| Database down, revoke | Works at once on the node of the pod. The daemon adds the serial to the local revocation list and ends the sessions on that node. The periodic 60-second sweep removes the pod label once the database is reachable, stopping new connections to TCP 22. The tombstone goes to a local spool. The daemon retries it and raises an alert. Other nodes apply the revocation list and end their sessions when they read the tombstone, or when the certificate expires. Each node reads missed tombstones in order at each reconnect and each minute. An alert fires when a node has not applied a tombstone within 2 minutes. |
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
| 3. A node change needs a revoke | A change inside the approved node set and window signs the same key again with no new approval. The signer allows this re-sign because it keeps the original token and the window (token specification, section 7). Removing a node never needs approval. A node outside the set needs an `ssh-amend` token, never a revoke. |
| 4. Pods cannot reach the broker | Pods use the node-local socket. No Service, selector or network policy is on the path. Each agent pod runs a start-up self-test and a canary that connect and call `status`. A failure fails readiness and raises an alert. The daemon rolls out without a gap (see section 10). |
| 5. Revoke refused | Revoke has no approval, no version check and no database on its path. Any node daemon accepts it for its caller pod. It is idempotent. A test runs it with the approval service and PostgreSQL stopped. |
| 6. Empty event table | There is no foreign event table. The contract is the token specification with test vectors that run in both CIs. The daemon exports `approval_tokens_total{result}`. An alert fires when valid tokens fall to zero while requests arrive. |

## 9. Migration of an existing deployment

A deployment with a Go broker and a Python node provider moves without downtime:

1. Keep the same CA key and the same `TrustedUserCAKeys`. Certificates from both systems are valid during the whole move.
2. Shadow phase: Keywarden runs beside the old broker on every node. It decides on a copy of each request but does not sign and writes no label. The copy holds the pod identity, the node set and the limits, because the old broker has no token. The shadow compares the pod identity, the node set, the attestation, the limits, the extension cap and the revoke result. The token path is tested in parallel with the command-line issuer. The shadow spends nonces only in a shadow table. The gate is one week with no unexplained difference.
3. Cutover phase: move one node at a time. A flag for each node switches the principals command and the pod client. The gate for each node is a canary login, a revoke test, a cross test and 24 hours without error.
4. Rollback: flip the flag back. The old parts stay installed until the end.
5. Removal phase: after all nodes run one week without error, remove the old parts.

### Coexistence of labels

The old broker sweeps every pod that has its label and removes labels without its own grant record. So during the shadow and cutover phases:

- Ownership is per label, not per pod. A pod can hold labels of both systems for a time.
- Keywarden marks each grant that it owns with a marker label.
- Keywarden sets and removes only the node labels of its own grant rows, and the marker. It never sets or removes the shared umbrella label. It never touches a label for a node that has no node role.
- A small change in the old broker makes it write, on a marked pod, only the node labels of its own old and new grant, and keep the umbrella label. Its sweep on a marked pod checks only the labels that its own record names.
- The pod client routes by target. A node without a node role goes to the old broker until the removal phase. A revoke goes to both systems until the removal phase.
- A test in the cutover phase: a pod with a Keywarden grant gets and loses an old-broker grant, and its Keywarden labels stay.
- The admission policy that limits who may change the grant labels allows the Keywarden account to set the same labels and the marker.
- The removal phase removes the exception and the marker rule.

### Wire compatibility until the removal phase

Both systems must accept each other's certificates and records:

- Keywarden certificates use the existing key ID grammar and the same user name for the same pod.
- The `node` role keeps the user ID rule, the home folder root, the users state folder, the user database service name and the metric names of the Python provider.
- Serials are random 64-bit values from one space, so a revocation entry never matches a certificate of the other system by chance.
- The gate for each node includes a cross test: an old certificate on a Keywarden node, and a Keywarden certificate on a node that still runs the old provider.

### Switch of running pods

A pod spec is made before the pod is scheduled, so a chart value for one node cannot switch running pods. So:

- Every agent pod mounts the node folder read-only from the first phase.
- The node setup writes a flag file for each node into that folder.
- The pod client reads the flag at each call. It uses the Keywarden socket or the old broker.
- The old broker stays reachable until the removal phase. A rollback then switches running pods too.

### Nodes without a node role

A node that cannot run the `node` role (for example a laptop) cannot be attested. Keywarden does not offer it. Requests for such a node go to the old broker until a separate change ports its rules and defines its gate. The removal phase waits for that change.

## 10. Rollout of the daemon

The `broker` and the `signer` run as one pod on each node, and a node has only one daemon. A restart must not leave a node without one:

- The rollout uses `maxSurge: 1` and `maxUnavailable: 0`.
- The signer state is in a host folder on the node, shared by the old and the new pod, and locked (see the token specification, section 7). So a rollout does not lose it, and two signers on one node never share a write.
- Each pod binds its own socket in the hostPath folder (the name holds the pod UID).
- After readiness, the pod renames a stable link in the same folder to its own socket. A rename is atomic, and a client resolves the path at each connect.
- On SIGTERM the old pod fails readiness at once. It keeps its listener open for a bounded accept window. The window ends after 100 ms with no new connection, or after 2 s in total, whichever is first. The old pod serves each connection that arrives in the window. It then closes its listener, finishes its requests and exits.
- The new pod renames the link at warm readiness, before the DaemonSet counts it as ready. The old pod gets SIGTERM `minReadySeconds` (10 s) or more later. So a client that connected to the old socket at the swap is accepted long before shutdown. The accept window helps only a connection that arrives at the moment of shutdown.
- A test runs a client loop during a rollout. It must see no connect failure.
- A test makes a re-sign after a rollout of the daemon. It must succeed.
