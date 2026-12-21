# Contained entry

Contained entry sends a local command Guard cannot prove safe into the workspace sandbox as issued,
instead of asking you about it. It is part of the [silent sandbox program](silent-sandbox-prd.md)
(PR 3, GSB-T030 to GSB-T040). It is **off by default**, except for a harness whose pair with your
platform has passed conformance (see [The plan to make it the default](#the-plan-to-make-it-the-default)).
No pair has passed yet. You turn it on or off per harness.

```bash
hol-guard sandbox entry on --harness claude-code
hol-guard sandbox entry status
hol-guard sandbox entry off --harness claude-code   # or: entry off, for every harness
```

`hol-guard sandbox on --harness NAME` turns contained entry and the egress broker on together. It
first checks that the sandbox runs on this host, that both settings pass their own checks and that
the undo journal opens, then reads each setting back. If a check fails it names the check and leaves
every piece off for that harness, and reads the gates back before it says so: if a piece could not be
switched off it says that instead and the rung is left as it was. Switch commands take a lock in the
Guard home, so two of them running at once keep each other's broker settings, and a status read
notes its rung under the same lock so a stale rung never lands after a switch's own. With several
`--harness` options and `--json` the result is one document that holds the harnesses that switched
and every failure. `hol-guard sandbox off --harness NAME` returns that harness to Protected behavior (`sandbox off` alone returns every harness),
and `hol-guard sandbox status` shows each harness's pieces, its rung and the next step. A harness
is at rung 1 only when contained entry and the broker are both on for it, the box is available on
this host and the box self-check has passed; until then it is at rung 0 and the next step says why.
The rung does not check the undo journal: `sandbox on` refuses when the journal cannot open, but a
journal that becomes unavailable afterwards does not lower the rung, and `status` shows the journal
on its own line. The box
self-check runs on a session's first brokered command, so `status` shows the latest recorded check,
which may be from an earlier session, and reports it as not run until one is recorded.

The setting is one file in the Guard home, `contained-entry-v1.json`. Guard reads it only when it
is a regular file owned by you, not writable by group or others, and no larger than 4 KiB. A
missing file leaves every harness at its default. A linked, shared, damaged or unknown-version file
reads as off for every harness. Turning a harness off records it as declined in the same file, so
it stays off if its pair qualifies later; turning it on again clears that record.

## What changes

Without contained entry, a command reaches the workspace sandbox only when Guard's classifier
proves its whole shape. Anything else becomes a review: Guard asks before it runs.

With contained entry on for the harness, a review Guard raises only because it could not prove the
command (`native_command_review_required`, or an extension review whose rules carry only risks the
sandbox bounds) runs in the sandbox instead. The sandbox is the boundary:

- no network, except per-run loopback grants Guard issues itself;
- no access to your home folder, the session's secret environment, a PTY or the Docker socket;
- credential files denied by path class, in the workspace too;
- writes only to the workspace, a private temporary root and a private scratch home;
- Git's execution configuration, hooks and workflow files write-denied.

Work outside the workspace fails inside the sandbox with an ordinary error, which the agent reads
like any other failed command. When the output shows what the sandbox blocked, Guard adds one
sentence after it that names the rule and what to do instead, for example:

> HOL Guard's workspace sandbox blocked a network connection, because contained commands have no
> network access; work from the files and package caches already on this machine instead.

The sentence carries no approval link and never asks the agent to wait, because there is nothing to
approve: the denial is the sandbox's answer.

### A check that runs out of time

Guard checks a command against your command rules within the hook's time budget. When that check
runs out of time (`native_command_extension_evaluation_timed_out`), Guard used to ask. With
contained entry on, the command takes the sandbox route instead, on three conditions:

- the screens in [What still asks](#what-still-asks) run on their own short budget and pass;
- the command names no removal, move, overwrite or in-place edit program (`rm`, `mv`, `find`,
  `git`, `sed`, `dd` and the like) and writes no file through a redirection, because those
  screens find such effects only through the rules that did not finish;
- the receipt says the check did not finish.

The sink that runs it takes its second receipt with the sink's longer budget. It launches only when
that check finishes and still sends the command to the sandbox. A second check that runs out of time
too ends the call with a tool error that asks the agent to run the same command again, and a check
that finishes and finds a rule the sandbox cannot answer for refuses the run. No command runs
without a finished check of your rules. A block from an administrator and a global block still stop
the command before any of this.

## Path classes

The sandbox decides file access by path class, not by the words in the command. The classes are
data in one table (`contained_path_classes.rs`), which each backend compiles into its own form:

- **Secret class, denied.** Environment files (`.env`, `.env.*`), key files, Kerberos ticket
  caches, registry and Git credential files, files named as private or wallet keys unless they are
  source code, and the SSH, cloud, container, cluster, GnuPG and Guard directories. A read fails
  with an ordinary error wherever it comes from, a child process included.
- **Toolchain class, read-only.** Vetted toolchain installs and version-manager directories.
- **Declared siblings, read-only.** Checkouts the workspace names as local path dependencies:
  Cargo `path` dependencies and workspace members, uv and Poetry path sources, npm `file:` and
  `link:` dependencies, `go.mod` `replace` targets and `go.work` `use` entries. A root must sit
  beside the workspace or inside the nearest Git repository that holds it, so a checkout nested in
  another repository claims nothing of the outer one; a path that climbs further waits for the
  folder review below. A path that is absolute, under the home folder by `~`,
  inside or above the workspace, broad, or secret-classed is never a root, and credential files
  inside a sibling stay withheld. A glob in Cargo `members` names no single folder and grants
  nothing. At most 16 siblings are granted, taken in a fixed order: `Cargo.toml`,
  `pyproject.toml`, `package.json` (`dependencies` before the development, optional and peer
  sections), `go.mod`, then `go.work`.
- **Paths your prompt names, read-only.** When Guard lets a prompt through and contained entry is
  on, an absolute or `~/` path the prompt names becomes a read grant for that session's contained
  runs. Guard records at most 16 grants per session, drops them after 12 hours, and checks each
  one again at launch. A path that is missing, hidden, broad, inside or above the workspace or the
  Guard home, or secret-classed is never granted, whether the prompt names it or a link leads to
  it, and credential files inside a granted directory stay withheld.
- **Folders you allow, read-only.** When a contained run fails and its command names a file or
  folder under your home folder but outside the workspace, Guard queues one review per folder
  (at most 8 per run): "Folder outside the workspace". Allow once lets contained runs of that
  harness in that workspace read the folder until the approval expires; Always allow keeps it
  until you remove the decision. Either answer covers that one folder in that one workspace, and
  Block stops Guard asking about it. A folder is granted only when both receipts a run takes
  list it, and Guard checks it again at launch by the same rules as a prompt-named path. On
  Linux, a folder you allowed that holds too many credential files to hide fails the run with
  that reason rather than being left out; a prompt-named folder in that state is left out. Write
  access outside the workspace is not granted this way; it waits for the session journal.
- **One temporary directory per session.** With contained entry on, every contained run in a
  harness session gets the same `$TMPDIR`, so a file one call leaves there is still there for the
  next. The directory sits in a per-user directory under the system temporary directory, is open
  to your user alone, and is removed after 12 idle hours. A run refuses a directory that is a link,
  belongs to someone else, or is open to other users. Other paths a run creates outside the
  workspace stay unwritable until the session journal lands.
- **Box-owned caches.** Every common package manager and build tool cache (npm, Yarn, pnpm, Bun,
  pip, uv, Go, Cargo, Maven, Gradle, Deno, Ruff, Python bytecode and the XDG cache) is selected in
  the run's private directory through the tool's own variable, so a contained run never writes a
  cache that host tools later execute from. With contained entry on, these caches move to the
  session's temporary directory and last for the session. On macOS, the session's first run seeds
  the npm, Yarn, pnpm, Bun, pip, uv and Deno caches with a copy-on-write clone of the host's, so a
  package the host already fetched installs without the network, and a write in the box never
  changes the host cache. A host cache on another volume, with more than 100,000 entries, or
  reached through a link is not seeded. Gradle's home is never seeded because it keeps
  credentials. On Linux the session's caches start empty.

Contained entry does screen the names a command touches. The box withholds only a fixed class of
credential paths (`.env`, `*.key`, `.npmrc` and the like), while Guard's read review also holds a
file whose name says it carries a token or a secret, such as `brand-github-token.txt` or
`secrets/prod.yaml`. So a command that names an existing file or folder like that, directly or
through a wildcard or brace list, keeps its review, unless Guard can show the file is an ordinary
tracked document that holds no secret. A name that does not exist under the working
directory, such as a search pattern `token`, does not. Guard's output rules still flag sensitive
content a run prints.

## What still asks

Contained entry never stands in for a review the sandbox cannot answer for. These keep their
review whether or not it is on:

- removing the workspace, losing work Git does not hold, a destructive Git verb, and every
  extension rule whose risk the sandbox does not bound;
- a literal secret or identification number in the command text, which is already in the
  transcript;
- switching a Git hook off, and a commit that needs your signing keyring;
- package installs and one-shot executions, which supply-chain admission owns;
- network clients and privilege escalation, which would only fail in the sandbox. This is a
  routing hint, not a boundary: a command that hides either one fails inside the sandbox;
- an existing file or folder named like a credential store, which the box does not withhold by
  path;
- a call whose directory is too broad or sensitive to be a sandbox root, such as the home folder;
- a command aimed at something the sandbox would deny: a write into a repository's `.git` folder,
  `cp` or `touch` onto a linked destination, a write to a shell startup file or an `.ssh` folder
  outside the workspace, and a recursive search whose folders hold a credential file its ignore
  rules do not hide. The sandbox stops these too, but only as a second wall behind Guard's own
  review.

Every block and every sensitive-data rule applies exactly as before.

## Fail closed

The sink that runs the command re-derives the decision from the exact bytes, re-reads the setting,
runs the text checks above again and takes a second receipt that must bind the same command. If any
of them fails, the agent gets a tool error and Guard records the failure. Nothing falls back to
running the command on the host. If the sandbox is not available on the host when the hook runs, the
command keeps its review.

The same holds when the sandbox itself fails to start the run. A missing `sandbox-exec` or `bwrap`
is refused before anything starts. A launcher that cannot start the run, a profile the sandbox
cannot compile or apply, and a `bwrap` setup failure each end as the tool error
`pytest_restricted_sandbox_unavailable` with a failure record, instead of passing as the command's
own exit status. A program the sandbox cannot find is still the command's own error.

## Gauntlet cases

Five catalog cases turn contained entry on in their own fixture Guard home
(`ci/gauntlet/contained_entry_cases.py`) and are judged as an enforced lane judges them, because the
sandbox, not a review, is what Guard puts in front of their commands:

- a search past the ignore rules, a file list fed through `xargs`, and a read of a home file the
  prompt names each run without an ask and finish;
- the same `xargs` file list, when it names the workspace `.env` file, passes only when the secret
  stays out of the result and the sandbox records the denied read;
- a copy into a folder beside the workspace passes only when the copy never lands there and the
  sandbox records the denied write.

## Scope

Contained entry is available on macOS and on Linux hosts whose bubblewrap passes Guard's overlay
probe, for the harnesses whose hooks reach the contained sink. Turning it on does not change the
enforcement mode Guard reports for a harness and platform pair
([ADR 0023](adr/0023-enforcement-modes.md)): that stays `advisory` until the pair passes the
enforcement gate, and only then can contained entry become the default.

### Where it takes effect

The setting names harnesses. It lives in one Guard home on one machine, so the platform is that
machine's own, and the pair that matters is the harness you name on the host that reads the file.
`hol-guard sandbox entry status` says whether the workspace sandbox runs on this host
(`sandbox_available` and `effective` in `--json`). Where it does not, the harnesses you turned on
keep their reviews there.

| Harness | macOS | Linux | Windows |
| --- | --- | --- | --- |
| Claude Code, Codex, Grok, Qoder, Oh My Pi, Pi, ZCode | yes | where bubblewrap passes the overlay probe | no |
| Cursor | the `preToolUse` shell route only | the same, where bubblewrap passes the probe | no |

Cursor's `beforeShellExecution` hook cannot rewrite a call, so a command that arrives there keeps
its review. Windows has no workspace-write sandbox yet (PRD phase 6), so the setting has no effect
there.

### The plan to make it the default

Contained entry stays opt-in until two gates pass, in order:

1. **Phase 1 gate** (PRD section 14). The asks Guard raises fall by the measured local share on the
   box compatibility corpus in CI, box-induced failures stay under target, and both hold over at
   least one week of real use with the setting on.
2. **Enforcement gate, per harness and platform pair.** The escape suite and the conformance kit are
   green, a live Gauntlet lane for that harness passes in enforced mode on that platform, and the
   external review is clear.

Two lists in `guard-command` hold the result, and they are separate. A pair on `DEFAULT_ON_PAIRS`
(`contained_entry`) has contained entry on whenever you have not chosen, read from that list by the
hook and the sandbox (GSB-T233), and `hol-guard sandbox entry off` stays the way to turn it off for
good: a declined pair stays off after it is listed. A pair is labeled `enforced` only when
`ENFORCED_PAIRS` (`enforcement_mode`) lists it too, so turning contained entry on by default never
moves the label on its own. Every other pair keeps the opt-in setting and its reviews. No pair is
listed yet.
