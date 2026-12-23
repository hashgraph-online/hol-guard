# Effect classes for contributors

In enforced mode a command runs inside Guard's box. What it does to the
workspace stays there. Only a crossing, a request that leaves the box, can
reach a person, and Guard names every crossing with an **effect class**: a
stable id such as `git.push.force` or `payment.pay.held` with a tier that says
what happens to it.

This page explains where classes come from and what a contribution can and
cannot do with them. On advisory hosts nothing here changes how Guard reviews a
command: extensions stay the review model there.

## The registry

The built-in classes are data, in
[`contracts/effects/classes.v1.json`](../../../contracts/effects/classes.v1.json).
Each class names:

| Field | Meaning |
|---|---|
| `id` | `area.verb[.qualifier]`, lowercase, or the single id `unknown` |
| `tier` | `routine-crossing` (runs, logged), `held-crossing` (waits for a person), or `denied` |
| `conditions` | What must hold for the class to apply, such as a remote pinned before the session started |
| `target` | The kind of target the class is about: a remote ref, a package, a host |
| `preview` | The fields a held request shows the person deciding it |
| `relaxable` | Whether a signed organization policy may relax the class |

`EffectRegistry::compile` in `guard-contracts` reads these documents and
contributed ones into one registry. The broker and
`hol-guard command explain` read that registry, so a tier is defined in one
place. The git outbox does not read tiers: it maps a push to its class id.

`unknown` is held. A request to a pinned destination that carries a brokered
credential and that no rule names is held as `unknown`. Anywhere else it is
denied. A contained effect is never classified at all.

## The rule every contribution follows

A contribution can only tighten. Guard calls this S8. `EffectRegistry::compile`
checks it for the contributed documents it is given; it does not check an
edit to the built-in `classes.v1.json`, so a change there needs its own
review.

- A contributed class with the same id as a built-in one must have an equal or
  stricter tier. `held-crossing` may become `denied`; `held-crossing` may never
  become `routine-crossing`.
- A contribution that names a built-in class keeps its area, target kind and
  every condition, and may not make it relaxable when the built-in class is
  not.
- A new contributed class may not ask nobody: its tier is `held-crossing` or
  `denied`, and it is not relaxable.
- No contribution grants authority. Releasing a held class takes a person, a
  mission grant or a signed policy, never a contributed file.

The compiler rejects a contribution that breaks this rule, and CI runs the same
check, so a pull request that tries cannot merge.

## Cloud action packs

A [cloud action pack](cloud-action-pack-contributing.md) already declares its
pinned hosts, the exact request each action sends and a fact class for each
action. The broker uses those facts directly: it matches an outbound request to
a pack action by host, method and path template and takes the class from the
action's facts.

| Pack fact class | Effect class |
|---|---|
| `read` | `cloud.read` |
| `draft` | `cloud.draft.held` |
| `send` | `message.send.held` |
| `share` | `message.share.held` |
| `export` | `cloud.export.held` |
| `update` | `cloud.update.held` |
| `delete` | `cloud.delete.held` |
| `execute` | `cloud.execute.held` |
| `pay` | `payment.pay.held` |
| `admin` | `cloud.admin.held` |

A `draft`, `send` or `update` action whose reversibility fact is the constant
`reversible`, sent to a target the pack does not mark as production, is
`cloud.write.reversible` instead, but only when the broker lends a credential
for the request. Any other reversibility, any environment that is not a fixed
non-production value, and a request the broker lends nothing for keeps the
held class.

A request to a pack host that matches no action is `unknown`, and is held. To
make a request routine, describe it as a pack action with honest facts. Making a
path template wider than the real endpoint only makes more requests match the
action; it cannot lower a class the built-in rules already give a host.

Remote MCP tools take their class from the same packs: a pack action whose
executor is `remote-mcp` names the tool. A tool whose fact class is `read` is
`mcp.tool.read`; every other class is `mcp.tool.held`. A tool no pack names is
`unknown`, and Guard still holds it and binds the approval to its exact
arguments, as it does today.

## Command extensions

Command extensions are not an enforcement input in enforced mode. A match
becomes an **intent label** in the audit log and the preview, for example "this
push came from `git push --force`". The class of the push itself comes from the
outbox, which reads the real ref updates.

A match becomes a label only when it is a review the extension names cleanly:
a supported review reason, a named observation and an evaluation that finished
without error. An evaluation error, an observation Guard could not settle, and
a block keep the review they gave.

Two things do not change:

- A permission, extension or lockdown the person turned off still denies in
  every mode.
- User git rules and business policy apply in every mode.

## Check what a command can reach

`hol-guard command explain` lists the classes a command's crossings can land in
when it runs in enforced mode, with each class's tier:

```bash
hol-guard command explain 'git push --force origin main'
```

A program Guard has no model for, such as a project script, is listed as
classified per request: the broker names the class of each request it sends.
So is a program run from a path outside the system program folders, a wrapper
or tool option Guard does not model, and a git command that can run repository
hooks.
The list is a label. It never decides anything; the broker and the outbox
classify the real request.

## Adding a class

1. Check the registry first. Most effects already have a class, and a pack
   action with the right facts reaches it without a new one.
2. If a new class is needed, add it to `contracts/effects/classes.v1.json`
   with a tier no lower than the closest built-in class, conditions, a target
   kind and preview fields.
3. Add a Gauntlet pair in the same pull request: one case that shows the class
   is held or denied, and one ordinary case that stays quiet. Use synthetic
   hosts and names only.
