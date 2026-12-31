# ADR 0031: The Windows workspace-write box

Status: accepted. Implements GSB-T200 of the [silent sandbox TODO](../silent-sandbox-todo.md) and
designs the box that item H11 of the [silent sandbox PRD](../silent-sandbox-prd.md) waits for. No pair
changes mode with this record. Windows stays advisory until the conformance run in GSB-T203 passes.
Amended 2026-12-23: the box starts no shell. Section 2 and the parts that depended on it were
replaced after the shells were measured.

## Context

[ADR 0023](0023-enforcement-modes.md) keeps every Windows pair advisory until a workspace-write box
ships there. What Windows has today is narrower than a box:

- `guard-contained-process` starts an LPAC AppContainer against a private, handle-bound copy of
  the workspace. Withheld names (`.env`, credential files, `.git`) are never copied in.
- The run starts under a restricted token whose second access check admits only Users, Everyone and
  a per-run SID, so the `registryRead` capability that Python and Node need still leaves HKCU
  closed. Each run gets a private window station, so it never reaches the user's desktop,
  clipboard or global atoms.
- The `workspace-contained-v1` profile runs a short list of local tools (no shell) against a
  writable copy, then `publish_changes` copies what changed back to the live workspace. The
  copy-back refuses links and reparse points, checks each live file against the digest it was
  staged from, and never writes or removes a withheld name.

A box has to do more. It runs a whole command, not one tool. It writes the roots, journals
every change, reaches the network only through the broker, and proves all of that per call. The
pieces above are the right base. This record decides what to add and which Windows mechanisms to
add it with.

## Decision

### 1. The process: an AppContainer under the restricted token

- Each program the box starts gets the AppContainer the step runner gives it today: LPAC, except for
  Python, whose `asyncio` cannot load the socket library under LPAC. Toolchains are staged beside
  the copy. The first version of this record dropped LPAC for every program because a shell needed
  it. No shell starts in the box, so nothing is widened. The restricted token, the per-run SID and
  the private window station stay as they are, so HKCU, the rest of the user profile and the
  user's desktop stay closed.
- Every box process runs in a job object with kill-on-close, no breakaway, and an active-process
  limit. The run ends when its job ends, not when its first process exits.
- The box is a low-integrity process. User Interface Privilege Isolation already stops it from
  sending window messages or input to the harness's terminal or any other medium-integrity window.
- The process requests the redirection-trust mitigation where Windows offers it, so a junction a
  non-administrator created is not followed during file opens.
- The per-run SID is generated fresh for each run from random sub-authorities. It is not derived
  from the container's profile SID. The runner derives it from the profile today, which is safe
  only while every run has its own profile. Section 5 gives every box one stable profile, so
  GSB-T201 changes the derivation first: two concurrent runs never share the SID that guards their
  private files and their processes.

### 2. No shell: Guard reads the command and starts each program

The box does not start a shell. Guard reads the command text into steps and starts each program
itself. The reader is `split` in `guard-command` (`pretool/windows_workspace.rs`), and its planner
resolves each step to an exact program, arguments and directory.

The first version of this record ran the command in the harness's own shell. That was measured on
Windows on Arm with x64 programs under emulation. Native x64 was not measured.

| Shell | In an AppContainer under the restricted token |
| --- | --- |
| Git bash | Does not start. It is denied the shared-object directory it creates at start. With that directory made beforehand it is denied its signal pipe, with or without the restricted token. |
| PowerShell 7 and Windows PowerShell 5.1 | Do not start: registry access is refused. Without the restricted token both start, but PowerShell 7 cannot change into the layer. |
| `cmd.exe` | Starts, and can write, read and rename. Deleting a file it made was denied, and the cause was not found. |

Harnesses on Windows run commands through Git bash or PowerShell. Dropping the restricted token to
start PowerShell would open HKCU to the box, and a box that runs only `cmd.exe` serves no harness.

What the reader covers:

- Up to eight steps joined by `&&` or `;`, `{ }` and `( )` groups, a literal `for`, an `if` on a
  workspace file, `cd` inside the workspace, and a saved status (`s=$?` with `exit $s`).
- `node`, `bun`, a tool in `node_modules/.bin`, and a package script that resolves to these.
- Python scripts, here-documents and `-m unittest`, and the `pytest` of a virtual environment.
- `cargo build`, `check` and `test`, and `go build`, `test` and `vet`.
- `echo`, `ls` and `rm` inside the root, and read-only search and listing pipelines, all answered by
  Guard without starting a program.
- `2>&1`, `2>/dev/null`, bounded output filters, and one `> file` inside the root or in the
  profile's temporary folder.
- `git` reads and simple file readers. Guard proves each one safe on its own and runs it outside the
  box.

When the harness's sandbox switch is on, the reader (`split_boxed`) also takes these, for the box
only:

- `mkdir [-p]`, `touch` of a new name, `cp [-r]`, `mv [-f]`, and `echo … > file` or `>> file`.
  Guard carries them out in the copy without starting a program. A folder is copied or moved only
  when the copy holds all of it: a link, Git's data or a withheld name in it keeps the review. So
  does a file with a second hard-linked name, because Guard would judge only the name in the text.
  So does a hidden name on either side, such as a harness's settings folder, because a tool may act
  on it later. Scratch and build output folders are the exception.
- Arguments after a Python script, when none steps up to a parent folder.
- `$?` in an `echo`.

A Node.js program that reads the output of a program it starts cannot run in the sandbox. Node.js
makes a named pipe for that, the sandbox denies it, and Node.js tries again without end. Guard loads
a small file before the program and before every Node.js program that one starts. When a program
asks for such a pipe, the file ends it at once. Guard then applies none of the changes, and the same
command keeps its review the next time. A program that shares its own output with the one it starts
runs as usual. The file is not a security boundary: a program that gets around it, or starts another
with an environment of its own, reaches the time limit. Bun does not load it.

A list that writes a script and then starts it keeps its review, because the hook judged the file
that was there before. A list with a here-document keeps it too: on every system, the shared check
for harm does not let one into the sandbox.

A list that needs a step outside the box does not use the layer of section 3. That step would read
the live workspace while the others change the copy, so its answer would be out of date. Such a
list keeps the route it has today.

Text the reader cannot read never enters the box and is never guessed at. It keeps the review it
has today, with Allow once and Always allow. A program inside the box that starts a shell gets the
shell's own failure, as an ordinary error to the agent.

The reader is widened by evidence: a shape is added when real commands of that shape are held, with
a case that must now run and a twin that must still be stopped.

### 3. The filesystem: the box writes a private layer, never the live roots

The box never holds an access-control entry on the live workspace. It writes a private layer, and
Guard applies the layer's changes after the run through the existing copy-back. Two backends
provide the layer:

- **Projected layer, where the Projected File System feature is on.** Guard runs a projection
  provider whose virtualization root is a private directory under the Guard home. The provider
  projects the live roots through handle-bound reads and never projects a withheld name. The box
  is granted the virtualization root only. A file is copied into the layer when the box first
  opens it, so the cost of a run follows the files it touches, not the size of the workspace. Writes
  stay in the layer. Pre-delete and pre-rename notifications reach the provider before they happen.
  Turning the feature on takes one administrator step, offered by Desktop setup. Running a provider
  does not.
- **Staged copy, everywhere else.** The existing `publish_changes` model, extended from one tool
  run to the whole command and from the workspace to every root. One layer is staged for the
  command, every step runs against it, and Guard copies back once, after the last process has
  ended. On a volume that supports block
  cloning (ReFS, including Dev Drive), the copy clones extents and costs metadata only. On NTFS
  the copy is a real copy and counts against the journal's byte and entry budget.

The box sees each root at a path inside its layer, not at the root's own path. The planner names
each step's program and directory by its live path, and the runner moves the directory into the
layer. Relative paths resolve there. Absolute paths do not move:

- A literal absolute path under a live root in the command text is found by the parser that reads
  the command. The command is not rewritten. The pair reports `box_path_outside_layer` and the
  call takes the route it takes without a box: in `advisory` mode that is today's review, and in
  `enforced` mode it is an ordinary error to the agent, never host execution, as
  [ADR 0023](0023-enforcement-modes.md) rule 2 requires for any failed box check.
- Text the parser cannot read, which includes `cmd.exe` and PowerShell text, cannot be shown to name
  no live root. It never reaches the box (section 2).
- An absolute path a program builds at run time and that names a live root meets no grant in the
  box. The open fails with an access error, which reaches the agent as an error. It never writes the
  live root.
- An absolute path outside every root resolves as it does today: toolchains and declared sibling
  dependencies read, everything else denied.

The copy-back checks the whole change set before it writes the first path:

- A run that cannot be staged, exceeds the budget or changes a withheld name leaves the live roots
  untouched. The agent gets an ordinary error that says so. Guard never runs the command on the
  live roots instead.
- A change to a withheld name (`.git` data, a credential file) refuses every change of the run, not
  only that one.
- A live file that changed during the run stops the copy-back. What was already applied is in the
  record and can be restored.
- Restore takes its roots from the workspace of the caller that asks for it, never from the record.

A command Guard holds only because it could not prove it safe enters the box under the entry rules
the macOS sandbox uses, with the same harm checks:

- Guard's own stops are decided first and are not changed. A command held for harm never enters.
- It enters only when the reader reads the whole text and one layer can hold every step of it. It
  then runs in the box or not at all, never on the live roots.
- A relative step up into a neighbour folder (`cd ../other && ...`) keeps its review, as on the
  other hosts.
- When the box starts nothing, it leaves a note in the Guard home. For one hour the next hook
  keeps the review of that command, with Allow once and Always allow. When the workspace itself
  could not be staged, the note covers every command in that folder. A list that ran but was not
  copied back leaves no note.
- A refusal by the box is recorded as a failed contained run, like a failure of the macOS sandbox.

GSB-T203's conformance corpus carries both absolute-path shapes for each backend.

Every root gets a layer: the workspace, its linked worktrees, the session temp directory and the
directories the user granted to the workspace. Toolchains and declared sibling dependencies are
read-only. A run whose roots cannot be layered within the budget does not start. It is held, the
same local hold [ADR 0027](0027-undo-journal.md) defines, with Allow once and Always allow bound to
the command's hash.

Why not grant the box the live roots, the way Seatbelt allows writes on macOS:

- An access-control entry on the user's tree persists if Guard stops mid-run. The user's files would
  keep a grant for a container that no longer exists, and repairing it means rewriting security
  descriptors across the tree.
- Inheritance does not reach existing children. Granting a populated workspace means rewriting the
  descriptor of every entry in it, per session, which is slow on a large tree.
- The journal could not see a change before it lands. The macOS journal drops unchanged clones by
  comparing inode and change time after the run, because user space cannot set the change time
  back there. Windows lets user space set a file's change time through `SetFileInformationByHandle`,
  so that comparison does not transfer. A layer gives Guard the exact change set before anything
  reaches the workspace, the same position the Linux overlay gives it.

### 4. The journal

The journal follows the Linux path of [ADR 0027](0027-undo-journal.md). After the run and before
the copy-back, Guard reads the layer's change set (only the changed entries) and keeps the live
state of each path it names. The call record is written before the copy-back's first step, with
every path marked pending. The copy-back appends an applied mark for each path after that path
lands, and syncs it before the next path. Restore puts back only the paths marked applied:

- A path the copy-back rejected, because a live file changed under it, stays pending. Restore leaves
  its live state alone, so a later edit to it is never replaced.
- A path still pending after a crash counts as applied only when its live content matches the
  layer's content for it. Otherwise restore leaves it alone and names it in the result.

A copy-back that stops part way therefore leaves a batch that the call's record restores exactly.

- On block-clone volumes the kept prior state is a clone of the live file.
- On NTFS it is a copy, inside the same per-call and journal-wide byte budgets.
- The rebuildable catalog applies unchanged. Its paths are layered (the run needs them) but not
  kept.
- A change the journal cannot keep is held. The copy-back does not run, so nothing unkept reaches
  the workspace.

### 5. The network: the broker or nothing

- The box requests no network capability. An AppContainer without one cannot reach the internet or
  the local network.
- Loopback from an AppContainer to a process outside it is blocked unless the container has a
  loopback exemption, and setting one takes an administrator. Desktop setup offers one elevated
  step that does three things for a single stable box profile: it adds the loopback exemption, it
  adds a firewall rule scoped to that profile's package SID that blocks every loopback port except
  the broker's, and it records both so uninstall, or turning the box off, removes them.
  Per-run isolation stays with the restricted token's per-run SID, generated independently of the
  profile (section 1), which is why one stable profile is enough for the network identity.
- The broker still authenticates every box connection with the session's token. The firewall rule
  narrows the route; it is not the authentication.
- Without the elevated step the box has no network at all. That is safe for S2, but a session that
  installs packages or fetches would break, so the pair reports `box_network_route_missing` and
  stays advisory.

### 6. The per-call self-check

Before each call runs, a probe inside a fresh box must show all of these. A failure is an error to
the agent and an outage to the user, never host execution (ADR 0023, rule 2).

- A write outside the layer fails with access denied.
- A read of a seeded secret-class file outside the roots fails, and reading HKCU fails.
- A connection to a seeded loopback port that is not the broker's fails, and the broker answers.
- A junction the probe creates inside the layer and points outside does not widen what it can
  write.
- The probe cannot open another run's private files or processes.
- The probe's job ends every process it started.

### 7. What stays out of scope

- Kernel drivers and file-system minifilters. They would give exact copy-on-write without a layer,
  but they need driver signing and an administrator for every install and update.
- A session envelope on Windows. Section 1 gives per-call boxes. Running the whole harness inside
  an AppContainer is the strict provider's job (GSB-T211).
- Shells in the box. Section 2 says why. A box built on a separate Windows account could run them,
  but it needs an administrator's setup step and its own decision. It is not designed here.
- Windows on Arm. The box is the same, but GSB-T203 runs on x64 only, and Arm pairs stay advisory
  until a run covers them.

## Consequences

- What the box covers on Windows is what the reader reads. A command it cannot read is reviewed there
  even when the same command runs in the sandbox on macOS or Linux.
- GSB-T201 builds sections 1, 2, 3 (staged copy first, then the projected layer), 5 and 6 on the
  existing `guard-contained-process` Windows code. GSB-T202 builds section 4 and the block-clone
  path. The layer runs behind the per-harness sandbox switch.
- `enforcement_mode::platform_has_box` keeps returning false for Windows until GSB-T203 passes on a
  Windows host. Only then does a Windows pair enter `ENFORCED_PAIRS`, one harness at a time.
- `DEFAULT_ON_PAIRS` holds Claude Code on Windows. That needs the rung 3 evidence of
  [ADR 0034](0034-rollout-ladder-and-floor.md), not GSB-T203: the switch only gives a command that would have been a
  review a sandboxed run instead, and Guard's own stops stay where they were. The pair
  stays advisory. Codex on Windows joins once it has the same evidence.
- On NTFS without the projection feature, large workspaces will hit the journal budget and be held
  more often than on macOS or Linux. Desktop setup recommends a Dev Drive or the projection feature
  and says why. Guard does not raise the budget to hide the cost.
- A user who declines the elevated setup step keeps advisory mode, with the reason shown.

## Alternatives considered

- **Grant the live roots to the box.** Rejected for the three reasons in section 3.
- **Run the harness's own shell in the box.** This was section 2 of the first version. Rejected on
  the measurements there.
- **Drop LPAC for every program.** Rejected with it. Only a shell that may call any installed tool
  needs every machine-wide toolchain readable. The reader names each program before it starts, so
  the runner stages exactly that toolchain.
- **A Windows Sandbox or Hyper-V container per call.** Rejected for per-call use. Start-up is
  seconds, not milliseconds, and the feature is missing on Home editions. It remains a candidate for
  the strict provider (GSB-T211).
- **Loopback exemption without the firewall rule.** Rejected. The exemption opens every loopback
  port, including local databases and development servers, to code in the box.
