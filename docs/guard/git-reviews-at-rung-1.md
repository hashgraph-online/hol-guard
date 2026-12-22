# Git reviews at rung 1

Which git commands still raise a review when the sandbox is on, and why each one is kept
(GSR-T057). Routine fetches, clones and fast-forward pushes to a pinned remote produce no ask. Every
other git effect is one of three things: a held class named in the effect catalog, a stop a
protection case depends on, or a defect to move into the box or the outbox.

## Held classes

The broker's effect catalog (`contracts/effects/classes.v1.json`) is the source. A held class asks a
person in person, and no policy rule may relax it. None is lowered by the remediation: a test
(`tests/test_git_effect_class_floor.py`) pins the tier of every git and package class, so lowering
one fails CI.

| Class | Tier | What it covers |
| --- | --- | --- |
| `git.fetch.pinned` | routine, silent | A fetch or clone from a remote pinned before the session started |
| `git.push.routine` | routine, silent | A fast-forward push of an unprotected branch to a pinned remote with no workflow, credential file or secret |
| `git.push.force` | held | A push that rewrites a remote branch |
| `git.push.protected` | held | A push to a ref a protection pattern or the code host protects |
| `git.push.delete-ref` | held | A push that deletes a remote ref |
| `git.push.tag` | held | A push that creates or moves a tag |
| `git.push.workflow-change` | held | A push that changes a workflow definition |
| `git.push.foreign-remote` | held | A push to a remote no pin names |
| `git.push.credential-file` | held | A push that adds a credential file |
| `git.push.secret-literal` | held | A push whose added text carries a secret literal |
| `git.fetch.unpinned` | denied | An authenticated fetch from a remote no pin names |
| `git.push.known-secret` | denied | A push that carries a credential the session lends |

Every held class keeps Allow once and Always allow where it is supported, bound as the
[approval invariant](approval-invariant.md) says. A denied class has no review: no answer releases it.

## Reviews on the host route

A git command Guard reads on the host, outside the box, is reviewed only when Guard cannot prove it
is a read or a write the workspace rules allow. Each such review is in one of the three groups
above. A review that is none of them is a defect, and it is fixed by releasing the shape into the box
with a Gauntlet case, never by a new proof that releases it to the host (GSR-D6).

The list of host-route reviews raised at rung 1 comes from the approval center, not from this file:
it is a measurement. It is taken after seven days of rung 1 use, and any review in it that is not a
held class or a protection case's stop is entered as a defect with its Gauntlet case.

## What is not decided here

No held git class is lowered, no stop a protection case depends on is retired, and no approval
binding is widened by this list.
