# ADR 0022: Approval invariant amendment for effect-bound reviews

Status: proposed. The text below is the exact amendment to
[the approval invariant](../approval-invariant.md). The document itself is edited in the same pull
request as the code that first raises a review at an effect boundary (pull request 10 of the
[silent sandbox program](../silent-sandbox-todo.md)), not before. Until then the invariant applies
unchanged everywhere.

## Context

[ADR 0021](0021-effect-model.md) moves decisions from command text to observed effects. In enforced
mode most work never reaches a review: contained calls run, and routine crossings are performed by
the broker. What remains reaches a person as a **held crossing**: an irreversible or high-blast
effect, or an unknown one on a pinned destination.

The invariant says every review offers Allow once and Always allow, and that an approval ends only
when the user removes it or the command's hash changes. A held crossing has no command hash in any
useful sense: the same effect can come from `git push`, an alias, a script that links a git library,
or a GUI client. Binding to the text would bring back the failure ADR 0021 removes. The invariant
needs to say what an effect-bound review binds, without dropping either choice.

## Decision

1. **Both choices stay on every review.** A review raised at an effect boundary offers Allow once
   and Always allow. Allow once binds the **effect digest**. Always allow binds the **effect key**
   (class, target identity, credential identity, verified condition set).
2. **"The command's hash changes" generalizes to "the bound identity changes".** For a text-bound
   review the bound identity is the token it has today. For an effect-bound review it is the key or
   digest. Precedent: the browser `site-verb` grant is durable, has no argument hash, and sits beside
   the exact-action choices.
3. **Always allow never crosses classes.** A key for `git.push.routine` on one remote says nothing
   about `git.push.force` on that remote. The broker decides coverage from the observed effect.
4. **Held classes need presence.** Both choices remain, and each requires proof of presence on a
   path no box can reach. This tightens the binding without removing a supported choice.
5. **What authorizes a held release.** A held effect is released by exactly one of two things:
   presence bound to that effect's digest (Allow once, or the first release under Always allow), or
   a saved decision on its effect key that a present person created while looking at a concrete
   effect of that key. A later effect released under a saved decision gets no new presence proof
   for its own digest; that is what Always allow means, and the invariant requires the choice. The
   key bounds what it covers: class, target, credential and the verified condition set, so a later
   push that changes any of them (a force update, a protected branch, a workflow file, a new remote)
   is a different key and asks again. Every release under a saved decision writes an authorization
   record that names the decision, and the user removes the decision from the same place as any
   other approval.
6. **A denial that policy could permit records a proposal** that offers both choices, so "can be
   approved" also holds for denials. Only invariant-level refusals are terminal: a secret-class read
   without a lease, access to approval authority, a write to Guard state.
7. **Migration.** The release that introduces effect binding asks once more for saved approvals
   whose command reaches a held class, and saves the answer under the effect key. Saved approvals
   for commands that become contained stop being consulted, because nothing asks. The invariant
   already sets the precedent for a one-time re-ask when token shape changes.
8. **Advisory hosts are unchanged.** Where Guard reports advisory
   ([ADR 0023](0023-enforcement-modes.md)) the current token rules apply in full.

Every regression test the invariant lists keeps passing without modification. New tests are added
for the effect-key path, and none of the listed tests is relaxed.

## Exact edits to `docs/guard/approval-invariant.md`

These land with pull request 10. Line references are to the document as of this ADR.

### Edit 1: rule 3 (after line 31)

Replace:

```markdown
3. Always allow is saved against the command's hash. Every part of Guard (the
   Rust resident, the Python daemon, the hook paths and the dashboard) honors
   it.
```

with:

```markdown
3. Always allow is saved against the command's hash. Every part of Guard (the
   Rust resident, the Python daemon, the hook paths and the dashboard) honors
   it. A review raised at an effect boundary in enforced mode (see
   "Effect-bound reviews" below) saves Always allow against the effect key
   instead, and Allow once binds the effect digest.
```

### Edit 2: rule 4 (lines 32 to 37)

Replace:

```markdown
4. An approval ends only when:
   - the user removes it, or
   - the command's hash changes.

   An approval saved under the command hash survives a rule change, a new
   extension, a different reason code or a change of environment.
```

with:

```markdown
4. An approval ends only when:
   - the user removes it, or
   - the identity it is bound to changes: the command's hash for a text-bound
     review, the effect key or effect digest for an effect-bound review.

   An approval saved under the command hash survives a rule change, a new
   extension, a different reason code or a change of environment. An approval
   saved under an effect key survives the same changes, and also a change of
   the command text that produced the effect.
```

### Edit 3: terminal verdicts (lines 53 and 54)

Replace:

```markdown
Only terminal verdicts are excluded. `block`, `sandbox-required` and `allow`
are not reviews, so there is nothing to approve.
```

with:

```markdown
Only terminal verdicts are excluded. `block`, `sandbox-required` and `allow`
are not reviews, so there is nothing to approve. Running a call in Guard's box
is the `sandbox-required` route completed, so it asks nothing. In enforced
mode a denied crossing that policy could permit records a proposal that offers
both choices; only invariant-level refusals (a secret-class read without a
lease, access to approval authority, a write to Guard state) are terminal.
```

### Edit 4: new section, inserted before "## What the hash covers" (line 117)

```markdown
## Effect-bound reviews

In enforced mode Guard decides on the effect a call has where it becomes real,
not on the command text that led to it ([ADR 0021](adr/0021-effect-model.md)).
Contained calls and routine crossings ask nothing. A held crossing is the one
effect-bound review, and it keeps both choices:

- **Allow once** binds the effect digest: the effect key plus the exact
  payload identity, such as the old and new object ids of a push. It releases
  that one effect.
- **Always allow** binds the effect key: the effect class, the target
  identity, the credential identity and the verified condition set. The next
  effect with the same key runs without a card until the user removes the
  allow.

Both choices require proof of presence on a path no box can reach. A held
effect is released either by presence bound to its own digest or by a saved
Always allow on its key that a present person created; a release under a saved
decision writes an authorization record naming that decision. The card
shows the effect, built from what the broker observed (refs and commit counts,
package and version, recipients, the diff of a host-trigger change), never
only the command text.

An effect key never covers another class. Always allow for `git.push.routine`
on a remote does not cover `git.push.force` on that remote, and a change in
target, credential or verified conditions is a different key, so Guard asks
again with both choices.

The release that introduces effect binding asks once more for saved approvals
whose command reaches a held class, and saves the answer under the effect key.
Saved approvals for commands that become contained stop being consulted,
because nothing asks. Where Guard reports harness-contained or advisory
([ADR 0023](adr/0023-enforcement-modes.md)), the text-bound rules above apply
in full.
```

### Edit 5: "Where it is enforced" table, new rows (after line 178)

The code paths are named when pull request 10 lands. The rows are:

```markdown
| Effect key and effect digest | `rust/crates/guard-contracts/src/effect_model.rs` (`compute_effect_key`, `compute_effect_digest`) |
| Effect-bound Allow once and Always allow for a held crossing, with presence proof | the broker's held-crossing release (named in pull request 10) |
| Proposal with both choices for a denial policy could permit | the broker's denial path (named in pull request 10) |
```

### Edit 6: regression tests, new entries (after line 209)

```markdown
- `rust/crates/guard-contracts/tests/effect_contracts.rs` (`effect_key_binds_class_target_credential_and_conditions`, `effect_key_is_stable_across_releases`)
- the effect-bound review tests added in pull request 10: a held crossing offers Allow once and Always allow; Always allow is honored for the same key and refused for another class on the same target; a release without presence proof is refused; a permit-able denial records a proposal with both choices
```

## Consequences

- The invariant keeps its two promises (both choices, honored until removed or the identity
  changes) and gains a second kind of identity.
- Presence becomes a requirement for releasing held classes. A self-approval from inside a box is
  structurally impossible, which closes the gap where an agent could reach approval authority.
- One extra prompt per saved approval that reaches a held class, once, at migration.

## Alternatives considered

- **Keep text binding for held crossings.** Rejected: the same text has different effects, so the
  binding is both unsafe and non-reusable.
- **Offer only Allow once for held crossings.** Rejected: it breaks the invariant for a supported
  execution route, and the effect key gives a safe durable binding.
