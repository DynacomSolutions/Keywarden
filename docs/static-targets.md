# Static targets

A static target is an SSH target that runs no `keywarden-node` daemon. Examples are a
workstation, an appliance or a virtual machine that cannot host the daemon.

A normal target is a node. A node submits signed attestations, and the signer refuses to sign for
it without a fresh one. A static target has no node role, so it can never be attested. The
operator declares each static target in a JSON file. Only a declared name skips attestation.

## Configuration

Pass the same file to `keywarden signer` and to `keywarden broker` with `--static-targets <json>`.
The file is an object keyed by target name. Names use lower-case letters, digits, `-` and `+`.

```json
{
  "workstation-debug": {
    "extra_principals": ["debug-user"]
  },
  "workstation-ops": {
    "extra_principals": ["ops-role"],
    "exclusive": true,
    "max_minutes": 15,
    "allow_extension": false,
    "require_owner_approval": true,
    "owner_issuers": ["approval-service"]
  }
}
```

| Field | Default | Meaning |
| --- | --- | --- |
| `extra_principals` | none | Principals that a grant for the target adds to the certificate, after the agent principal. |
| `exclusive` | `false` | The target must be the only target of its grant. It cannot be combined or amended in. |
| `max_minutes` | none | The longest life of a grant and of every certificate for the target. |
| `allow_extension` | `true` | When `false`, an `ssh-extend` token for the target is refused. |
| `require_owner_approval` | `false` | The token must name an approver. Needs a non-empty `owner_issuers`. |
| `owner_issuers` | none | Issuer IDs that count as owner approval. Required when `require_owner_approval` is `true`; start-up fails when the list is empty. |

Unknown fields and invalid values stop start-up. An extra principal must not match the agent
principal pattern.

## Gate

- The signer holds its own copy of the rules. It does not trust the broker.
- The broker checks the rules first. A refused request does not spend the approval token.
- Attestation is the only gate that a static target skips. The token, the key fingerprint, the
  pod and session binding, the window cap and the single-use nonce still apply.
- A node that is not declared always needs an attestation. An empty file changes nothing.
- A mixed grant of a node and a static target needs the attestation of the node.
- Every certificate (new grant, extend, amend and re-sign) ends at most `max_minutes` from now, for the shortest `max_minutes` of any static target in the grant.
- An exclusive target never shares a grant: every token kind is refused when the resulting set has more than one node.
- A refusal returns the stable error code `target_policy`. An exclusive target in a set returns
  `node_set_mismatch` from the signer.

## Limits

A certificate stays valid after a revoke until it expires, because the target has no daemon to
apply the revocation list. Use a short `max_minutes` for a sensitive target.
