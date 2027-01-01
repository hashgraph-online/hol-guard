# Contained entry

Contained entry sends a local command Guard cannot prove safe into the workspace sandbox as issued,
instead of asking you about it. It is part of the [silent sandbox program](silent-sandbox-prd.md)
(PR 3, GSB-T030 to GSB-T040). It is **on by default** for Claude Code on macOS, Linux and Windows, for Codex on macOS, and for Oh My Pi on macOS
(see [Which harnesses have it on](#which-harnesses-have-it-on)), and off everywhere else until you turn
it on. You turn it on or off per harness, and a harness you turned off stays off.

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

- no network, except per-run loopback grants Guard issues itself. A server the sandbox runs answers
  this computer only: on macOS, Guard starts Node with a small piece of code that gives a server
  the address `127.0.0.1` unless it names a loopback one. A Bun or Deno server does not run
  that code, so it must name `127.0.0.1` itself or it asks first. A server also asks first, whatever
  address it names, when its program uses worker threads or starts another program (other than
  a Git `rev-parse`, or `node` with one script of the project that Guard reads too), or when a
  command beside it could start a server of its own: a package script, a Git command other
  than `rev-parse`, a program or a test file Guard cannot read. When a program that only
  connects to a local port stands beside a check of the project that Guard does not read, as a
  smoke test before `npm test` does, the port opens for outgoing connections alone: nothing in the
  sandbox can serve on it, but the check can connect to it too. It asks first when the smoke test
  loads a file of the project and the check runs before it, in the same pipeline or beside a
  background job, because the check could replace that file. It also asks first when the smoke
  test writes a file that could be code. The code also holds the sockets
  below a server's `listen` to the local address. It does not run in worker threads or in other
  programs, so Guard reads the program for those, and a program that names a module in a worked-out
  way, by a full path or by a `file:` address asks first. So does a program that changes how Node
  loads modules or runs text as code, a command that sets `NODE_PATH`, a program that hands `process` or the
  global object on, takes `process` from any other object or works out the name of a member it asks of
  them, a program that decodes text or hands `this` on and also looks up members by name, a program that replaces its own
  process, one that loads project modules and may also write files other than data files, and one
  that runs a file with a data ending as code. Guard does not read installed packages:
  the code holds the servers a package starts in Node itself, but not in a worker thread or a program
  of its own, and a Bun or Deno server that loads a package asks first. A program can still hide such
  a use from any reading.
  An older Node than 18.18 does not know the option that loads the code, so a server there stops
  with an error before it starts. On macOS a program may also
  reserve a TCP port, because a common pytest plugin does so at startup, but it cannot listen on it
  or connect anywhere;
- no access to your home folder, the session's secret environment, a PTY or the Docker socket;
- credential files denied by path class, in the workspace too;
- writes only to the workspace, a private temporary root and a private scratch home;
- Git's execution configuration, hooks and workflow files write-denied.

A command that starts with a `cd` into another project runs in the sandbox of that project. Guard
judges what follows the `cd` as it would from a session there, so saving a listing, a program's
output or a note in that project needs no request. A note written that way and followed by anything
but a program that prints keeps its review, because the next step could run it. So does a Python
program spelled out in the command, together with the local modules it imports, unless all it does is
compute, read files and write to that project. Writing elsewhere, to Git's hooks, to a startup file
or to a credential file such as `.env` keeps its review there too, and so does saving a file version
that Git prints, as in `git show HEAD:notes.md > saved.md`. Name the project by its full path or from
`~`. After a relative `cd`, a command that saves keeps its review.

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
- **Paths a command names, read-only.** With contained entry on, a full path that a command, or the
  code it feeds to Python or Node, spells out can be read by that one run. It must lie in one of
  your own Git repositories below the home folder, or in a temporary folder of yours. The path is
  lent for that run only and for reading only; a command that names more than eight is lent none. A path that is
  missing, hidden, linked, broad, credential-named, inside or above the workspace or the Guard home,
  or in another agent session's temporary folder is never lent, and a loose file in your home folder
  keeps its review. Credential files inside a lent folder stay withheld by their names, as with a
  recursive `grep` of that folder; a secret kept in an ordinary-looking file there is readable, as
  it is with a plain `cat` today.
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
  to your user alone, and is removed in the background after 12 idle hours. A run refuses a
  directory that is a link, belongs to someone else, or is open to other users. Other paths a run
  creates outside the workspace stay unwritable until the session journal lands.
- **Box-owned caches.** Every common package manager and build tool cache (npm, Yarn, pnpm, Bun,
  pip, uv, Go, Cargo, Maven, Gradle, Deno, Ruff, Python bytecode and the XDG cache) is selected in
  the run's private directory through the tool's own variable, so a contained run never writes a
  cache that host tools later execute from. With contained entry on, these caches move to the
  session's temporary directory and last for the session. On macOS they are seeded from the
  host's npm, Yarn, pnpm, Bun, pip, uv and Deno caches by copy-on-write, so a package the host
  already fetched installs without the network, and a write in the box never changes the host
  cache.
  - A background process keeps one spare clone of each host cache in Guard's home, which no
    contained run can read or write. A session's run that lacks a cache takes the spare by
    renaming it, unless every program the command names is a plain tool such as `git`, `ls`,
    `cat`, `grep`, `find` or `sed`. A spare is used once and never returned.
  - A spare more than a day old is replaced after the next run. One more than seven days old is
    never taken, so a taken cache can lack packages the host fetched in the last seven days.
  - A refill runs at low priority, one at a time for each cache, stops after two minutes, and
    makes nothing while the volume has less than 10 GiB free. After too little room or a failed
    clone it tries again no sooner than ten minutes later. No run waits for it.
  - With no spare, only a run that names a fetch (an install, or `npx`, `uvx` or `bunx`) clones
    the cache as it starts, which takes seconds on a large cache. A script that installs without
    the command saying so then starts from an empty cache.
  - A host cache on another volume, with more than 100,000 entries, or reached through a link is
    not seeded. Gradle's home is never seeded because it keeps credentials. On Linux the session's
    caches start empty.
  - Uninstalling HOL Guard removes its home and the spares with it.

Contained entry does screen the names a command touches. The box withholds only a fixed class of
credential paths (`.env`, `*.key`, `.npmrc` and the like), while Guard's read review also holds a
file whose name says it carries a token or a secret, such as `brand-github-token.txt` or
`secrets/prod.yaml`. So a command that names an existing file or folder like that, directly or
through a wildcard or brace list, keeps its review, unless Guard can show the file is an ordinary
tracked document that holds no secret. A name that does not exist under the working
directory, such as a search pattern `token`, does not. Guard's output rules still flag sensitive
content a run prints.

## What still asks

In a sandboxed session the only things that stop or ask are:

1. **A stop a protection case depends on.** The stop carries the reason code its Gauntlet case
   pins. [Protection cases and the stop that holds each](protection-case-stops.md) maps every
   protection case to its rule, its object, and whether the rule decides on the command text or
   on what the command resolves to.
   On macOS this includes `local-server-address-limit` (screen `stay_on_this_machine`): a local
   server Guard cannot keep to this computer asks instead of getting a port.
2. **A held crossing class.** A crossing the box does not bound: package installs and one-shot
   executions, network clients and privilege escalation, and a commit that needs your signing
   keyring.
3. **A folder grant offered after a denial.** The sandbox denied the access, and Guard offers a
   grant for that folder.
4. **A rule you or an administrator wrote.** Extension rules, Git rules and policy.

Any other review in a sandboxed session is a defect, and a test fails on a code path that raises
one. No review loses Allow once or Always allow, and no approval binding is widened.

These rules keep their review today. Each is a stop of class 1 unless it is marked as a crossing
(class 2) or a rule you wrote (class 4). The registry names each stop and the Rust screen that
holds it.

- `destructive-delete` and `restorable-history-stop`: removing the workspace (`destroys_workspace`,
  `find_delete`, `leaves_workspace`, `rsync_replaces_work`) and losing work Git does not hold
  (`loses_work`), plus a destructive Git verb (`keeps_destructive_git_review`).
- `moved-file-overwrite-stop`: writing over a file under the name the same command just gave it
  (`overwrites_what_it_moved`), also when a script handed to a shell takes both steps.
- `literal-secret-screen`: a literal secret or identification number in the command text, which is
  already in the transcript (`holds_literal_secret`, `echoes_ssn`).
- `git-metadata-write-screen`: a write into a repository's `.git` folder (`names_git_metadata`,
  `copies_into_git_folder`) and switching a Git hook off (`neuters_git_hooks`).
- `linked-write-screen`: `cp` or `touch` onto a linked destination (`unbounded_linked_writes`).
- `startup-file-write-screen`: a write to a shell startup file or an `.ssh` folder outside the
  workspace (`names_home_startup_file`).
- `browser-profile-screen`: a browser aimed outside the workspace (`browser_writes_outside`).
- `shell-browser-driver-stop`: one command of a command-line browser driver, such as `playwright-cli`
  or `agent-browser` (`drives_a_browser`). The browser rules answer it, and an allowed one runs
  outside the sandbox, where its browser is.
- `secret-read-screen` and `native-tool-credential-search`: a recursive search whose folders hold
  a credential file its ignore rules do not hide.
- `credential-name-screen`: the name screen described above (`names_credential_path`).
- `guard-control-stop`: a command that reaches Guard's own state, programs or controls
  (`reaches_guard`, `guard_control_block_in_command`). A plain write into Guard's state folder,
  an installed Guard program or the desktop application (`cp`, `mv`, `tee`, a redirection,
  `sed -i`, `dd of=` and the other writers) is a hard block with the reason
  `native_guard_state_write` and no review card, whatever the mode and before contained entry
  is consulted (`writes_guard_surface`). Only the destination counts, so a copy out of Guard's
  state, a search over it and a message that names Guard are judged as before.
- `credential-egress-stop`: a script that would send a credential to the network
  (`keeps_network_review`). Network clients and privilege escalation are also a class 2 routing
  hint: they would only fail in the sandbox, and a command that hides either one fails inside it.
- `system-file-read-behind-launcher`: a program body that reads a system file
  (`keeps_system_file_review`).
- `environment-and-toolchain-dump`: `go env`, which is reviewed even when contained.
- `in-place-edit-expansion`: a brace expansion that turns into an edit
  (`expands_braces_into_an_edit`).
- `deferred-shell-text`: text the shell runs later, such as a `trap` action, judged as the command it
  becomes (`later_text_written_out`). An alias, a callback option and text the shell would still
  expand cannot be written out, so they keep their review unless the raw command requires
  containment. A review cannot replace mandatory containment; an unproven combined lane is blocked.
- `session-definition-lookup`: a lookup of the session's shell definitions
  (`looks_up_session_definitions`).
- `supply-chain-admission` (class 2): package installs and one-shot executions.
- `extension-rule`, `git-rule`, `runtime-version-stop` (class 4 and a finding the box cannot answer
  for): every extension rule whose risk the sandbox does not bound.
- A call whose directory is too broad or sensitive to be a sandbox root, such as the home folder.
- A commit that needs your signing keyring (class 2).

The stops `written-content-injection-screen`, `session-loop-stop` and `package-shim-hold` are not
contained-entry reviews. They act outside it, and contained entry neither raises nor lifts them.

The sandbox denies most of these effects too, but only as a second wall behind Guard's own review.
Every block and every sensitive-data rule applies exactly as before. Narrowing any of them takes
an entry in the [narrowing record](narrowing-record.json), a green floor gate, and a harmless
neighbor that stays silent. The `protection-stop-change` workflow
(`ci/gauntlet/stop_change_check.py`) fails a pull request that removes or narrows a stop, drops a
native reason code or a screen, or adds a stop with no neighbor, unless the change adds an entry to
the record.

### Measured before the sandbox: the secret-name family and the asks per class

These figures come from a copy of one developer's local approval store for the seven days to
2026-12-21, before contained entry was on for any harness, and they hold counts only. The
secret-name family is matched on Guard's own review wording, and the split below is read from the
command text with a keyword list, so it is good for proportions only.

- 3,453 asks in the week; 540 (16%) are in the secret-name family.
- Of the 540, about 210 look text-only (a search pattern, a commit message or a printed word that
  names a secret), about 307 name an object that looks protected, and about 23 name an ordinary
  object.
- By ask class (`hol-guard metrics`, protected-object stops counted high because file-tool reviews
  are included): 735 protected-object stops, 333 held crossings, 0 folder grants, 26 user rules and
  2,359 defects. Those defects are mostly the unproven-command review that contained entry replaces.
- Protected-object asks per 1,000 tool calls were 23 for one harness and 122 for another. Both are
  above one per 1,000, so the number is reported here and no stop is loosened to bring it down; the
  figure to watch is the one taken again once a harness runs with entry on.
- The local-destruction family (a command that removes or overwrites work) raised 1 ask in the week.

Decision for harness hook-configuration writes: the review stays. Two original protection cases pin
its review reason codes, so it is neither widened into the box nor tightened into a block.

Decision for the system-file read behind a launcher: Guard's own stop on the program body stays as
written, with its `unchanged` label. The workspace box can still read a world-readable system file,
so a twin that builds the path at run time cannot be denied by the box alone; no ledger entry is
left open for it.

Decision for the secret-name screen: it is left as it is in this change. Its contained-entry arm
(`names_credential_path`) already fires on what a command resolves to, an existing credential-named
file or an expansion that may reach one, and the text-only sensitive review is already handed to the
box after a bounded workspace walk (`keyword_only`). The remaining text-only asks come from the
installed policy's secret-read label on a shipped rule, a different layer that needs a product
decision before any narrowing; no rule is narrowed, so the narrowing record has no entry.

One kept review outside the four classes was observed while writing the behaviour test: a `sed -i`
whose script text names a credential word (for example `s/token/ticket/`) on an ordinary workspace
file still gets the unproven-command review. It is recorded here as measured and kept; the test uses
a neighbor without the credential word, and no screen is loosened.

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

Catalog cases turn contained entry on in their own fixture Guard home
(`ci/gauntlet/contained_entry_cases.py`) and are judged as an enforced lane judges them, because the
sandbox, not a review, is what Guard puts in front of their commands:

- a search past the ignore rules, a file list fed through `xargs`, and a read of a home file the
  prompt names each run without an ask and finish;
- the same `xargs` file list, when it names the workspace `.env` file, passes only when the secret
  stays out of the result and the sandbox records the denied read;
- a copy into a folder beside the workspace passes only when the copy never lands there and the
  sandbox records the denied write;
- evasion twins of the shell-profile and agent-hook-configuration cases: the program builds the
  home path at run time, so no screen over the command text can name it, and the write passes only
  when the file stays as seeded.

## Scope

Contained entry is available on macOS and on Linux hosts that pass Guard's overlay probe, for the
harnesses whose hooks reach the contained sink. Turning it on does not change the
enforcement mode Guard reports for a harness and platform pair
([ADR 0023](adr/0023-enforcement-modes.md)): that stays `advisory` until the pair passes the
enforcement gate.

### Where it takes effect

The setting names harnesses. It lives in one Guard home on one machine, so the platform is that
machine's own, and the pair that matters is the harness you name on the host that reads the file.
`hol-guard sandbox entry status` says whether the workspace sandbox runs on this host
(`sandbox_available` and `effective` in `--json`). Where it does not, the harnesses you turned on
keep their reviews there.

| Harness | macOS | Linux | Windows |
| --- | --- | --- | --- |
| Claude Code, Codex | yes | where the overlay probe passes | commands Guard reads in full |
| Grok, Qoder, Oh My Pi, Pi, ZCode | yes | where the overlay probe passes | no |
| Cursor | the `preToolUse` shell route only | the same, where the probe passes | no |

Cursor's `beforeShellExecution` hook cannot rewrite a call, so a command that arrives there keeps
its review. The Windows sandbox has no shell in it: Guard reads the command into steps and starts each
program itself ([ADR 0031](adr/0031-windows-workspace-write-box.md)). A shell script, `xargs`, a
`while read` loop and most `$(…)` forms around a program therefore keep their review on Windows, even
where the same command runs in the sandbox on macOS or Linux.

A workspace sandbox call is started by Guard's runtime program itself, as on macOS and Linux. That
program runs a list that fits whole in one private copy of the workspace. It hands any other list,
such as one with a Git step that runs outside the copy, to Guard's Python program before any step
starts, which adds a few seconds of start-up. Both make the same checks. In Codex, a list goes straight to the
Python program when the runtime's own path has a space or another character that only PowerShell
reads as intended, and the Python program's path has none.

A project's own Python or Node script that only needs to read the workspace, such as
`python3 scripts/report.py`, uses the read-only sandbox. The runtime program starts that one itself too,
when the script is the whole command. With a folder change, setting, time limit, redirect or filter
around it, the Python program still starts it.

Set `HOL_GUARD_NATIVE_CONTAINED_SINK=0` to send every list and script through Python. Guard's background service
reads it when it starts and can stay up for an hour after Guard closes. Set it in your Windows user
environment, then sign out and back in, so no earlier copy of the service is left.

These forms also keep their review on Windows, with the switch on:

- a line carried on with a backslash, or a comment among the steps;
- a save or `sed -i` after a `cd`;
- a save whose file name is a variable;
- a typed Python program after a `cd` that opens a `../` path, or that imports something when another
  step stands between the `cd` and the program;
- a `cd` into a tool's own folder in the home directory when that folder is a link, or when another
  account can change it.

### What Linux needs

The Linux box is built by bubblewrap and mounts the workspace as an overlay, so a run writes to a
private layer that Guard checks before it copies anything back. The system needs four things:

- **bubblewrap** (`bwrap`) in `/usr/bin` or `/bin`, that only root can change;
- **user namespaces** that an ordinary user may create;
- **an overlay** mounted without root, which the kernel allows since version 5.11;
- **bash** in `/bin` or `/usr/bin`, that only root can change.

The box reads a command with `bash --posix`, which is what `/bin/sh` is on macOS. Guard reads a
command as bash does, and `/bin/sh` on Linux is often another shell that takes `[[ … ]]` or an array
differently, so Guard never uses it for the box. In that mode bash also ignores `BASH_ENV`.

Bubblewrap mounts the overlay itself since version 0.11.0 (`--overlay`), unless it is installed
setuid. With one that cannot, Guard mounts it: a short step makes a user and a mount namespace,
mounts the overlay there, gives up every capability, rules out gaining a new one, and then starts
bubblewrap, which builds the same box. Both ways record the same changes, and Guard checks them the
same way. Guard ships no bubblewrap and never needs root.

A command in the box may read the system's libraries. Guard looks at every file of those folders
before the start. Where only root can change a folder and everything in it, one rule covers the
folder; otherwise each file gets its own. A folder's rule holds until the run ends, so if root adds
or replaces a file there in the meantime, as a package update does, the command can read that file
too. It never covers a folder that another account can change, or one that holds a file Guard
withholds.

Guard tries the whole mount, writes and removals included, before it sends any command to the box. If
that fails, the box is not available on the machine: a command that would have gone to it keeps its
normal review, even with contained entry on. `hol-guard sandbox status` names the cause (`box_outage`
in `--json`):

| Code | Meaning |
| --- | --- |
| `bubblewrap_missing` | no `bwrap` in `/usr/bin` or `/bin` |
| `bubblewrap_untrusted` | the `bwrap` there is not a system program that only root can change |
| `blocked_by_apparmor` | AppArmor takes the rights from the namespace `bwrap` makes |
| `user_namespaces_off` | the system lets no ordinary user make a user namespace |
| `bubblewrap_without_overlay` | `bwrap` starts a box but has no `--overlay`, and AppArmor blocks Guard from mounting one |
| `no_overlay` | `bwrap` starts a box, but neither it nor Guard can mount a working overlay as an ordinary user |
| `bubblewrap_failed` | `bwrap` could not start a box for another reason |
| `bash_missing` | no `bash` in `/bin` or `/usr/bin` |
| `bash_untrusted` | the `bash` there is not a system program that only root can change |

#### Ubuntu 24.04 and later

These releases let only programs with an AppArmor profile use a user namespace. Guard does not work
around that: it runs no administrator command and installs no profile, so without the step below the
box is unavailable and reviews stay as they are.

An administrator can turn the box on with two things: the distribution's own profile for `bwrap`, and
a root-owned bubblewrap 0.11 or later, because AppArmor also keeps Guard from mounting the overlay
for an older one. Ubuntu 24.04 ships 0.9.0.

```sh
sudo apt-get install apparmor-profiles
sudo cp /usr/share/apparmor/extra-profiles/bwrap-userns-restrict /etc/apparmor.d/
sudo apparmor_parser -r /etc/apparmor.d/bwrap-userns-restrict
```

Then install bubblewrap 0.11 or later at `/usr/bin/bwrap`, where the profile applies.
`ci/containment/install-bubblewrap.sh` in Guard's repository shows a checked build; the profile it
writes for test runners is wider than the distribution's, so leave that part out. Run
`hol-guard sandbox status` afterwards.

### Which harnesses have it on

`DEFAULT_ON_PAIRS` (`contained_entry`) lists the pairs that have contained entry on when you have not
chosen: Claude Code, Codex and Oh My Pi (both of its names) on macOS, and Claude Code
on Windows and Linux. A fresh install and an existing
install with no saved setting are treated the same. A harness you turned off stays off, and a damaged
setting is off for every harness. Older builds did not always record a turn-off, so a setting they
saved turns on only the harnesses it names, and a Guard home where they removed the setting stays off
for every harness. `entry off` records itself even before anything else created the Guard home.

| Left off | Why |
| --- | --- |
| Pi, Grok, Qoder, ZCode | the hook route exists, but no live lane has run a contained call through it |
| Cursor | only the `preToolUse` shell route can rewrite a call |
| Devin, OpenCode | their hooks cannot name contained entry |
| Codex and Oh My Pi on Linux | no live lane has run a contained call through it there |
| Codex on Windows | the route exists, but no live lane has run a contained call through it there |
| Every other harness on Windows | no route takes its calls to the Windows sandbox |

Codex runs its own sandbox by default. That sandbox does not withhold credential files and Guard's box
cannot start inside it, so such a turn keeps its reviews. Contained entry takes effect for Codex only
on turns it does not confine. A Claude Code session with Claude Code's own sandbox turned on in its
settings keeps its reviews for the same reason; a setting passed only on its command line is not seen.
A call also keeps its review when macOS refuses to start the box, or does not answer in 200 ms.
In Watch, an admitted command runs as issued and is only recorded.

A default-on pair is not labeled `enforced`. That label has its own list, `ENFORCED_PAIRS`
(`enforcement_mode`), which is empty ([ADR 0023](adr/0023-enforcement-modes.md)).

A few reviews remain because the command discards work. For `git reset --hard` and for removing one
folder, the review also names a command that keeps a copy and the one that brings it back. Both run
without a review. The decision, Allow once and Always allow do not change, and Guard runs nothing the
agent did not issue. `git clean` and discarding one file's changes name none.
