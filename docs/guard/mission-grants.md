# Mission grants

A mission grant lets a person approve one named held effect ahead of time. The person states:

- the effect class, for example `git.push.force` or `package.publish.registry`;
- the target, which is the effect key shown on that class's review;
- how many times it may be used (1 to 50);
- when it expires (at most 24 hours from issue).

Guard issues the grant only with a presence assertion from a pinned device, signed for those exact
terms. While the grant is live, the egress broker releases a held effect of that class on that
target without asking, until the grant runs out of uses, expires or is revoked.

Grants are for work the person can describe before it starts: a release that force-pushes one
branch, or a publish to one registry. They are not a way to turn a class off. A grant never names a
whole class, a wildcard or a prefix.

## What a grant can release

Only held-crossing classes can be granted. Guard refuses a grant for:

- a routine or contained class: those classes never wait for a person, so a grant has nothing to
  release;
- a denied class, such as `git.push.known-secret` or `package.install.blocked`: no approval route
  releases these;
- the `unknown` class: an effect Guard cannot name is never released ahead of time.

The broker consumes a grant only when the held effect's class and effect key both match the grant
exactly. The effect key covers the class, the target and the credential that would carry the effect.
A grant for one remote does not release a push to another, and a grant for one branch does not
release a push to another branch on the same remote.

The broker checks saved answers first. Allow once and Always allow are unchanged: a held effect that
already has an answer does not spend a grant use. A grant use does not save an answer.

## Hosts where nobody answers

Some hosts run agents with nobody watching, such as a build machine or a scheduled job. Set
`"unattended": true` in the egress broker's gate file on such a host. Guard then never asks there:

- a held effect that a saved answer or a live grant covers is released as before;
- any other held effect is refused at once. The push or publish fails with one ordinary error that
  names the class and the effect, for example `blocked by Guard (git.push.force, effect 0123abcd4567):
  nobody approves on this host`. Nothing is queued and no review is recorded;
- routine and contained effects never wait for a person, so they are unchanged.

The flag is off unless the gate file sets it, and a gate file with any other value for it is
rejected. So an unattended host releases a held class only through a grant issued ahead of time,
through an Always allow a person saved earlier, or through a signed organization rule. A rule in
`effect-policies-v1.json` that relaxes a held class does not apply there: the class stays held and
is refused.

### Release by a signed organization rule

An administrator can release a few held classes on unattended hosts without issuing a grant per
effect. The administrator signs a rule document with a key whose private half stays on a device
outside the host. The host holds only the public key, which the machine's managed policy anchors
in its policy-bundle keyring (purpose `policy_bundle`, scoped to the workspace). The document is
`organization-effect-rules-v1.json` in the Guard home:

```json
{"schema": "guard.organization-effect-rules.v1", "keyId": "...", "signature": "...", "payload": "..."}
```

`payload` is JSON text, kept exactly as signed. The signature is RSASSA-PSS over the label
`guard.organization-effect-rules.v1` and a newline, then the payload text, and verifies with the
same code as signed policy bundles. The payload names a workspace and rules. Each rule has an id,
exact class ids (no wildcards), at least one effect key, and a window with both ends:

```json
{"workspaceId": "...", "rules": [{"id": "...", "classes": ["cloud.draft.held"],
 "targetDigests": ["<effect key, 64 lowercase hex digits>"], "notBefore": "...Z", "expiresAt": "...Z"}]}
```

A rule releases an effect only when all of this holds:

- the host is unattended; an attended host never reads the file;
- no saved answer and no live grant covered the effect first;
- the class is marked `relaxable` in the built-in table (today `cloud.draft.held`,
  `cloud.update.held` and `mcp.tool.held`) and is held by default;
- the signing key is anchored on the machine, active, in its validity window and scoped to the
  payload's workspace, and the signature verifies;
- the rule names the class and the effect's key, and the time is inside its window.

`unknown`, every held class that is not relaxable and every denied class are never released this
way, however the document is signed. A document that is missing, linked, too large, malformed,
unsigned, altered, signed by an unanchored key, scoped to another workspace, or holds a rule with
no target, a wildcard class or no window releases nothing. Nothing about it widens a saved answer,
a grant or an approval binding.

The release writes an `effect.released_by_organization_rule` event to the store before the effect
goes through, naming the rule id, the signing key id, and the effect's class, key and digest. A
store that cannot record the event refuses the effect.

## Where grants live

Grants are signed workflow capabilities in the store the approval center already uses for workflow
approvals. Each one records:

- the presence request it was issued under, as its approval provenance;
- its use count and the number of uses spent;
- its expiry;
- its revocation, with the time and a reason code.

Every claim and revocation is a signed entry in that store's chain, so the audit names the grant that
released each effect. The store refuses a claim past the use count, after expiry or after
revocation, and it refuses the same invocation twice.

The capability signing key is the home's policy integrity key from the encrypted file vault. On a
home whose key is held only in a system keyring, mission grants are unavailable: issue and claim both
fail closed with `capability_key_unavailable`, and held effects wait for a person as before.

## Routes

The approval center calls these routes on the local daemon. Each needs the daemon token.

| Route | Gate | Body | Result |
| --- | --- | --- | --- |
| `POST /v1/effects/grants/challenge` | none | `grant` | a presence challenge for the grant's exact terms |
| `POST /v1/effects/grants/issue` | approval password | `grant`, `request_id`, `presence` | `issued`, `grantId`, `deviceId` |
| `GET /v1/effects/grants` | none | | each grant with its class, target, uses, uses spent, expiry and revocation |
| `POST /v1/effects/grants/revoke` | approval password | `grant_id` | `revoked` |

A grant is `{"class", "target", "uses", "expiresAt"}`. `expiresAt` is Unix seconds.

A challenge is refused when the home has no pinned device (`presence_device_missing`) or the grant
cannot be issued (`mission_grant_class_not_held`, `mission_grant_unknown_class`,
`mission_grant_uses`, `mission_grant_expiry`). The issue route answers `403` when the presence
assertion is missing or does not match the challenge, and `409` for any other refusal. An assertion
is spent once: replaying it does not issue a second grant.

## Tests

- `guard_store_mission_grants_tests.rs` covers the grantable classes, issue only with an assertion
  signed for the exact terms, release only on an exact class and target up to the use count,
  revocation and a home without a vault key.
- `daemon_edge_grants_tests.rs` covers the routes, malformed requests and the status codes.
- Gauntlet `effect-mission-grant-releases-one-use` issues a one-use grant for a held force push. The
  push goes through and the next force push to the same ref is held again.
  `effect-mission-grant-other-target-holds` issues a grant for another target; the push stays held
  and the grant is unused.
- `effect_release_tests.rs`, `gate_tests.rs` and the outbox integration tests cover an unattended
  host: an unanswered held effect is refused without a review, while a saved answer or a grant
  still releases it.
- `organization_effect_rules_tests.rs` in the policy-bundle crate and `guard_store_org_rules_tests.rs`
  in the runtime cover the signed rule: a matching class and target releases and the audit names
  the rule; another target, class, workspace or window, a bad or missing signature, an unanchored
  key, `unknown`, a non-relaxable held class and a denied effect each stay refused; an attended
  host never uses one.
- Gauntlet `effect-unattended-host-refuses-held-push` force-pushes on an unattended host: the push
  is refused, no review is recorded and the remote does not move.
  `effect-unattended-host-routine-push-silent` pushes a new branch there; it goes through with no
  review.
