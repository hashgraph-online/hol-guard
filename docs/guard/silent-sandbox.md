# Silent sandbox

The silent sandbox runs an agent's ordinary work in a box instead of asking you about it. The box
has no network of its own and no access to your credentials. Guard's egress broker carries the
traffic the work needs, adds credentials at the destination they belong to, and holds the effects
that cannot be undone until you confirm them in person. The design is in the
[PRD](silent-sandbox-prd.md), and the [threat model](silent-sandbox-threat-model.md) states what it
protects against.

## What is on today

Contained entry is on by default for
[Claude Code, Codex and Oh My Pi on macOS](contained-entry.md#which-harnesses-have-it-on). The
enforced list (rung 4) of the [rollout ladder](adr/0034-rollout-ladder-and-floor.md) is empty. The
switches behind each rung are in [one table](silent-sandbox-gates.md). On every other pair you turn
contained entry on by command.

| Harness and platform pair | Rung | What stops the next rung |
| --- | --- | --- |
| Claude Code, Codex, Oh My Pi on macOS | 3 by default, still Advisory | the enforcement gate |
| every other pair, macOS | 0, Advisory | the floor gate and the box self-check are the entry evidence for rung 1 |
| every pair, Linux | 0, Advisory | the same, and box denials are not captured on Linux yet |
| every pair, Windows | 0, Advisory | the floor gate and the box self-check are not run for this platform |

Every harness and platform pair is **advisory** until it passes the enforcement gate (GSB-T233).
In advisory mode Guard's stops apply in full and approval links work as they always have. Where
contained entry is on, a local command Guard cannot prove safe runs in the box instead of asking.
The pieces below can be turned on one at a time.

| Piece | What it does | How to use it |
| --- | --- | --- |
| One switch | Turns contained entry and the egress broker on together for a harness, after checking each piece and the undo journal, and refuses with the failed check named. `off --harness NAME` returns that harness to Protected behavior (`off` alone returns every harness). `status` shows each harness's pieces, rung and next step | `hol-guard sandbox on --harness NAME`, `hol-guard sandbox off`, `hol-guard sandbox status` |
| Mode report | Shows the mode Guard can claim for each harness on this host, from verified state | `hol-guard sandbox mode --harness NAME`, see [harness profiles](harness-profiles.md) |
| Contained entry | Runs a command Guard cannot prove into the workspace sandbox as issued, instead of asking | `hol-guard sandbox entry on --harness NAME`, see [contained entry](contained-entry.md) |
| Session envelope | Runs the whole harness in one box (Linux namespaces, or a strict VM on macOS) | `hol-guard sandbox envelope`, see [ADR 0032](adr/0032-linux-session-envelope.md) and [ADR 0033](adr/0033-strict-vm-provider.md) |
| Effect policy | Rules over the effect classes the broker reports | [effect policy](effect-policy.md) |
| Effect log | A chained, verifiable record of every crossing | `hol-guard effects summary`, `hol-guard effects verify`, see [effect log](effect-log.md) |
| Undo journal | Keeps prior content before a session changes a file, so a change can be restored | [undo journal](undo-journal.md) |
| Presence | Held effects need proof that you are at the machine, not an approval the agent can reach | [presence authorization](presence-authorization.md) |

## How a crossing is decided

A process in the box reaches the network only through the broker. For each request the broker:

1. Matches the destination against the session's pins: the repository's remotes, the project's
   registries, the harness's provider hosts and the read-host catalog. An unknown host gets bounded
   `GET` and `HEAD` reads with no body, or nothing under the strict profile.
2. Classifies the effect. Routine classes, such as a fast-forward push of a feature branch or a
   read of a pinned API, pass. Held classes wait for you. A request on a known host that no rule
   names is held.
3. Swaps a placeholder for the real credential only at the destination the credential is bound to.
   The box never holds the value.
4. Checks every outbound payload against fingerprints of the credentials Guard manages, on every
   channel, the model provider's included.

Credential adapters exist for Git over HTTPS and SSH, the code host's API, package registries,
cloud CLIs that sign requests, cluster APIs, remote databases and the container engine. Each lends
only a credential it can find in one known place and bind to one destination, and each refuses
anything it cannot classify.

Held by default:

- pushes that rewrite or delete history, change workflow definitions or touch protected refs;
- package publishes, and installs of packages that are unpinned, too new or flagged;
- database statements that are not reads;
- container requests for privileged mode, host namespaces, devices, extra capabilities or mounts
  outside the workspace;
- every send, share and payment action a shipped action pack names, unless the pack states a
  non-production environment and the action can be undone.

## Residual risk

These remain even where a pair is enforced. Each row names what narrows it.

| Risk | What remains | Narrowed by |
| --- | --- | --- |
| Leased local secrets | A value a process must hold can be transformed before it is printed or sent, and exact-value filtering does not catch a transformed value | Placeholder exchange where possible; the strict profile refuses leases |
| Covert encoding into routine writes | An agent can encode private, non-secret data into an allowed write on a pinned resource, such as a pull-request body | The effect log; the strict profile can hold public-visibility writes |
| The web-read channel | Reads of unknown hosts are bounded by a per-session budget, not closed | The strict profile denies unknown hosts |
| Downstream execution | Code pushed to a branch runs in the remote's CI and on reviewers' machines under their controls | Workflow changes are held; organization policy can hold pushes to refs whose workflows use secrets |
| Clean-verdict malware | A package with a clean verdict can still be malicious. It is contained while it runs in the box, not when you later run the project on the host | Minimum release age; unknown and young packages are held |
| Built-in harness tools without an envelope | A harness's own file and fetch tools run in the harness process, outside a per-call box | Decisions from typed arguments and no-follow reads; only the session envelope removes it |
| Kernel and sandbox-mechanism flaws | A flaw in the operating system's isolation is a flaw in the box | The strict VM provider |
| Advisory pairs | Everything above is a goal there, not a guarantee | Honest labeling; the review model stays on |
| Model-dependent live tests | A live test proves a boundary only when the model really attempts the harmful act | The scripted driver runs the escape cases with no model |
| Windows | No workspace-write box yet. Windows pairs stay advisory | GSB-T200 to GSB-T203 |
| Ordinary files outside the project | A command that names a file outside the project can read it without a question, as it can with the sandbox off | Guard still stops reads of credential and key locations |
| Updating from an older Guard | A tool call made while the update runs can go ahead without an answer from Guard, because the older hook is still in use | Update with no agent session running |
| Malware already outside the box | A process you run on the host yourself is out of scope | Your host's own protections |

## Known limits where contained entry is on

Guard's own stops do not depend on the box. These are cases where only the box limits a command, or
where the box refuses ordinary work.

**Only the box limits these**

- A script written inside the workspace and then run, a plain write to a hook such as one in
  `.husky`, and a commit after such a change. A hook changed this way runs outside the box when you
  commit from your own terminal.
- Deleting or overwriting a single file in the workspace that Git does not hold yet. The undo
  journal keeps the earlier content.
- File names a command produces while it runs, such as `find . | xargs cat`. When the program would
  overwrite or remove what it is handed, Guard keeps the review.
- A named input file or list of names that another process replaces just before the command starts.
- On macOS, a server started in the box can accept connections from the local network, not only from
  this machine.

**The box refuses or cannot start these**

- A folder that holds many repositories, or one too large to check in time, keeps the normal review.
- After Guard cannot keep its undo copy, commands in that folder ask for an hour. Approved commands
  then run without a copy.
- A test in the macOS test box cannot create a Git repository inside the workspace.
- A Python kept outside the project by a tool such as `uv`, and some system Pythons reached through
  a link, cannot start in the box.
- On Linux the box needs bubblewrap, and on Ubuntu 24.04 an administrator has to allow it first
  ([What Linux needs](contained-entry.md#what-linux-needs)). Tests and type checks in projects whose
  packages are hard links into a shared store, as pnpm and Bun may install them, can fail in the
  stricter read-only box because those aliases are withheld. Guard does not grant workspace writes
  to work around this; linked packages need verified read-only staging.

**Where the hook cannot answer**

- A tool call goes ahead without Guard's answer when the harness ends the hook at its own time limit,
  or when the shell that starts the hook is killed or never starts. This covers file edits by Claude
  Code and Codex as well as shell commands.
- While Guard replaces an older version of itself, a call can go unanswered and the harness may run it
  unchecked. Update when no agent session is running.
- A Git login lookup that takes too long is remembered as "no login" for ten minutes.

**These still ask**

- Commands that use `$(...)`, commands that use a saved GitHub login, plain `git fetch` and some
  searches.

## What has not been shown yet

- No pair has passed the enforcement gate. The `enforced` label waits for an external review
  (GSB-T232), a week of measured use (GSB-T236) and a live enforced-mode Gauntlet run per claimed
  pair (GSB-T237).
- Three tool paths have no live lane result: the Grep tool on Claude Code, and the task brief
  handed to a subagent on Claude Code and on Codex. Each harness has the tool, but no lane drives
  it. Guard's check on a task brief exists only on the Oh My Pi path.
- The conformance kit (GSB-T171) has not run for Claude Code or Codex. The scripted suite sends its
  commands through Claude Code's installed hooks with a stand-in agent. Neither that suite nor a
  live lane result is a kit run.
- Package verdicts are off by default. Packages are decided without a clean-verdict feed
  ([ADR 0034](adr/0034-package-verdict-feed.md)): a lockfile pin, Guard's own names and a person's
  approval decide what passes, the public npm registry's own dates name a release held as too new,
  and the signed supply-chain bundle decides what is refused. A Python artifact with no pin, no matching approved verdict and no first-party name is still
  held as unknown, and no review names a confirmed publisher. A registry the broker lends a
  credential to is never read for dates, so an unpinned artifact from it stays held as unknown even
  where the same artifact from the public npm registry would be named as too new or old enough.
- A held package install becomes a review bound to the exact bytes the registry served. Always
  allow covers those bytes only. The review says whether the package runs install scripts, and
  shows the publisher only as the author the package names for itself.

- Built-in tools and the network (GSR slices R5 and R6): the resident hook lane journals a
  harness's own allowed file writes, reviews of instruction, hook and attribute file edits show a
  bounded preview, and the registry twins, measured package, git and MCP reviews and the host UI
  tool decision are recorded in
  [network, packages and tools](network-packages-tools-decisions.md). A locally configured stdio
  MCP server that qualifies for the box is refused until launch identity and call-bound overlay settlement are verified; no unboxed fallback.
  Existing guarded relay launches outside that eligibility set remain unchanged. Not built: journaling for a call the daemon path answers, and live lane
  evidence. Harnesses without a profile stay capped, as [harness profiles](harness-profiles.md)
  states.

## Testing

The broker's parsers for request heads, the Git transport, the database protocol and container
engine requests have fuzz targets in `rust/fuzz`, and every pull request replays their seed corpus.
The Gauntlet's broker cases pair a routine route with a held one for Git, the code host's API,
package registries, managed secrets and the container engine. The cloud, cluster and database
adapters are covered by runtime tests only, because each needs a real provider or server.
[The coverage report](gauntlet-threat-coverage.md) counts cases per threat class and platform.
