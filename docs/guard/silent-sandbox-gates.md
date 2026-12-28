# Silent sandbox gates

Every switch that decides whether the silent sandbox is in play, in one place. Each row says where
the state lives, who can change it and what it is today. The ladder these switches serve is in
[ADR 0034](adr/0034-rollout-ladder-and-floor.md). With every switch off a harness behaves as
Protected mode does today.

| Gate | What it controls | Where the state lives | Who changes it | Today |
| --- | --- | --- | --- | --- |
| Contained entry | A command Guard cannot prove harmless runs in the workspace sandbox as issued instead of becoming a review | `contained-entry-v1.json` in the Guard home, per harness | the user: `hol-guard sandbox entry on\|off\|status --harness NAME` | the default below, until you choose |
| Contained entry by default | Contained entry is on for a pair unless the user declines (rung 3) | `DEFAULT_ON_PAIRS` in `contained_entry.rs` | a release that carries the rung 3 evidence | Claude Code, Codex and Oh My Pi on macOS; Claude Code and Codex on Windows |
| Egress broker | A contained run reaches the network only through the broker | `egress-broker-v1.json` in the Guard home, per harness | the user: `hol-guard sandbox on\|off`, or by editing the file | off for every harness |
| Package verdicts | Package downloads from a pinned registry are checked against lockfiles and the verdict cache | the `package_verdicts` field of the broker gate | the user, with the broker gate | off |
| Unattended host | No person answers reviews, so a held effect releases only by a saved answer or a mission grant | the `unattended` field of the broker gate | the user, on a CI host | off |
| Enforced label | `hol-guard sandbox mode` prints `enforced` for a pair (rung 4) | `ENFORCED_PAIRS` in `enforcement_mode.rs` | a release that carries the rung 4 evidence | empty |
| Package shim | The harness's shell is routed through Guard's shim instead of a hook rewrite | `SHIM_CHECKS_PASSED` in `harness_delivery.rs` | a release after the shim checks of ADR 0028 pass | empty |
| Undo journal | Earlier content is kept before a contained run changes a file | no switch of its own: it applies to every contained run | not applicable | on wherever a contained run happens |

## What decides the label

`hol-guard sandbox mode --harness NAME` combines the switches above. It prints `advisory` unless the
pair is on `ENFORCED_PAIRS` and the box self-check on this host passed. The reason it prints says
which part is missing. A `pair_not_qualified` reason means the pair is not on the list, and a
`box_self_check_unrun` reason means the host has not run the check yet: the self-check runs on a
session's first brokered contained run.

## What stays on with every gate off

Guard's own reviews, blocks and sensitive-data rules are not gates. They apply on every rung, with
the sandbox on or off. See [what still asks](contained-entry.md#what-still-asks).

## Where to look for outcome

A switch landing is not an outcome. Whether a user is better protected and asked less is shown by
the numbers `hol-guard metrics` reports and by the floor checks in the
[Gauntlet README](../../ci/gauntlet/README.md), not by a ticked item in the
[parent TODO](silent-sandbox-todo.md).
