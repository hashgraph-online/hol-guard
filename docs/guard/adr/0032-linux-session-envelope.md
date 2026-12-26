# ADR 0032: The Linux session envelope

Status: accepted. Implements the design half of GSB-T210 of the
[silent sandbox TODO](../silent-sandbox-todo.md): the first delivery route in section 9.8 of the
[silent sandbox PRD](../silent-sandbox-prd.md). No pair changes mode with this record. A pair
claims the envelope only after its conformance run in GSB-T213 passes.

## Context

[ADR 0028](0028-delivery-per-harness.md) ranks four delivery routes. The session envelope comes
first because it is the only route that also covers the harness process itself: its built-in file
and fetch tools, the MCP servers and hooks it starts, and any plugin code it loads. Today those run
on the host. Guard decides built-in tools structurally from their typed arguments (PRD item H3),
which narrows that gap but cannot close it.

Linux already has a per-call box. `restricted_pytest::workspace_linux` runs one command under
bubblewrap in fresh user, mount, PID, network, IPC and UTS namespaces. The workspace is the lower
layer of an overlay, every write lands in a private upper directory, and `workspace_overlay` checks
the upper directory against the protected-path denials before applying it. Credential files in the
workspace are hidden, and the box's only network route is the egress broker's forwarder.

The envelope reuses that box for a whole harness session. Three questions follow:

1. How does the workspace stay at its own path, writable to the harness, without losing the
   protected-path denials at any depth?
2. How does the harness reach its provider, its own state and Guard's hooks, when the box has no
   network and no Guard state?
3. What happens to the per-call boxes the harness would otherwise get?

## Decision

### 1. One overlay for the session, at the workspace's own path

The envelope mounts an overlay whose lower layer is the live workspace, at the workspace's own
absolute path. The harness, and everything it starts, sees the same paths it would on the host.
Its upper and work directories live in a per-session directory under the Guard home's state root,
on the same filesystem as each other, and never under `/tmp`, which may be memory-backed.

Writes stay in the upper directory until a **sync point**. At a sync point Guard runs the existing
overlay check (`check_workspace_overlay`) over the upper directory, records each path's live state
in the undo journal ([ADR 0027](0027-undo-journal.md)), and applies the changes that pass to the
live workspace. Because the check walks the whole upper directory, a write to Git execution
configuration, agent or editor configuration, or any other protected name is caught at any depth,
whichever process in the envelope made it. This is the property Landlock cannot express.

A change the check denies is not applied. It stays in the upper directory, the session effect list
names it, and a host-trigger change takes the held route of GSB-T142. One denied change does not
discard the others, unlike the per-call box: a session holds many unrelated calls, and discarding
them all would lose the user's work.

Sync points are:

- the end of each tool call, signalled by the harness's post-tool hook;
- the end of the session; and
- a quiet timer, so a long-running process's writes reach the workspace even without a hook.

Applying a change to the lower layer while the overlay is mounted is safe for coherence only in one
direction. After a sync, the upper and lower copies of a path hold the same bytes, so the envelope
keeps seeing what it wrote. A host-side edit to a path the session has also written is not visible
inside the envelope until the session restarts. Guard never resolves that silently: at the next
sync it compares the live path with the state it recorded at the previous sync, and a path changed
on both sides is held as a conflict, never overwritten. A path no sync has recorded yet is compared
with the session's start instead: if its status changed on the host after the harness started, it
is a conflict too. Each change is applied only after the live entry is moved aside and found
unchanged once more, so a host edit made during the sync itself is put back, not replaced. Removing
or replacing a directory first checks every entry below it the same way. A host-side edit to a path the session has
not written is outside Guard's promise until GSB-T213 measures it; the kernel documents changes to
a mounted overlay's lower layer as undefined.

### 2. What the envelope can reach

The envelope starts from the per-call box's base: system roots read-only, credential files hidden,
no host network, and no Guard state. It adds only what a harness session needs, all named in the
harness profile (GSB-T170):

- **Executable roots.** The harness's own install and the toolchains the profile names, read-only.
- **Harness state.** The profile's state and session directories, read-write and bound at their own
  paths. Credential files below a state directory or an executable root are hidden the way they are
  in the workspace, and a directory the walk cannot finish is refused. Configuration the harness reads but should not change at runtime is bound read-only, so an
  agent cannot widen its own permissions from inside.
- **Provider network.** The broker's forwarder, as in the per-call box. The profile's provider hosts
  are pinned in the broker, and the harness's proxy variables point at the forwarder. A harness
  that ignores its proxy variables has no network, fails the envelope self-check, and is not offered
  the envelope.
- **Provider credential.** A harness whose provider key arrives through an environment variable
  receives a placeholder bound to its provider host, exchanged at the broker
  (GSB-T192). A harness whose login lives in a refreshable credential file is not offered the
  envelope until its profile names a placeholder route for it. The envelope never binds a
  credential file into the box.
- **Hooks.** A per-session socket, bound read-only at a fixed path inside the envelope, carries the
  harness's hook events to the resident on the host. It accepts only hook events for its own
  session. A process in the envelope can send a forged event, but an event is a claim: it can ask for
  a decision or trigger a sync, which is safe at any time. It cannot answer a review, because
  approvals require presence on the host.

Anything else is absent. In particular user-level harness and tool configuration outside the
profile's state directories, shell profiles, launch items, other workspaces and the Guard home are
not mounted.

### 3. Calls inside the envelope

Inside the envelope a contained call runs as issued, in the harness's own shell, with no rewrite:
the envelope is the box. Guard does not start a nested per-call box, because the session overlay
already gives the at-any-depth denials and the broker already holds the network. Per-call
attribution comes from the sync at the end of each tool call. A call that the effect model holds or
denies outright, such as a push to an unpinned host, is still decided by the pre-tool hook before
it runs, exactly as outside the envelope.

The mode resolver reports `enforced` for an envelope session only when the envelope's own
self-check passes on that host: the overlay mounts at the workspace path, a protected write in a
nested directory is caught at sync, the box has no route except the forwarder, and a hook event
round-trips through the session socket. Otherwise the session runs with the per-call delivery its
profile names next, and the label says so.

### 4. The launcher

`hol-guard sandbox envelope --harness NAME [--state DIR]... [--config FILE]... [--exec-root DIR]...
-- COMMAND` starts a session. It runs in the Rust runtime and does the following, failing closed at
each step:

1. It makes a session directory, mode `0700`, under the Guard home's state root. The directory holds
   the upper and work layers, the sync record, the hook socket, the broker relay socket and the
   broker's certificate files.
2. It opens a broker session the way a contained call does. With no broker session the envelope has
   no network at all.
3. It asks the native operation `session_envelope_argv` for the launch, which refuses a state
   directory or executable root that reaches the home, the workspace or the Guard home, and a
   linked worktree.
4. It starts the harness with a small environment: a few terminal and locale names, the proxy
   variables with the certificate files at their path inside, and
   `HOL_GUARD_ENVELOPE_HOOK_SOCKET`. An interrupt or termination the launcher receives is passed on
   to the harness, and the final sync runs once the harness stops.
5. It syncs through `sync_session_overlay` after each post-tool or stop event on the hook socket,
   on a 30-second quiet timer, and once the harness exits. Each sync checks first, keeps an undo
   record of the paths that pass, and then applies only those paths.
6. When every change was applied it removes the session directory. When a change is held, in
   conflict, failed or left below one of those, it keeps the directory and says how many changes
   wait, without naming them. A path whose name is not UTF-8 cannot be matched against the
   protected paths and is held. When the final sync fails it keeps the directory and says so.

Bubblewrap starts the envelope in a new terminal session, so a harness that needs a controlling
terminal runs headless in this release. The harness profiles that point each harness's hooks at
the session socket arrive with the profile data (GSB-T170).

## Consequences

- One mechanism, the overlay check, protects the workspace for every process in the session, so the
  built-in tool gap (PRD item H3, residual risk 6) closes for harnesses that run in the envelope.
- The workspace takes the session's writes at sync points, not instantly. An editor on the host sees
  an agent's change after the tool call that made it ends, or after the quiet timer.
- A host edit to a file the agent has also written is held as a conflict, and the agent does not see
  it until the session restarts. GSB-T213 measures how often ordinary work meets this.
- Build output written in the workspace takes disk twice until the session ends: once in the upper
  directory and once in the live tree. The upper directory is cleared at the end of the session and
  counts against the journal's storage budget (GSB-T135) while it lives. Package and build caches
  stay in the box-owned cache home, as in the PRD's box contents.
- Credential files are found once, when the envelope starts. A credential file the host adds to the
  workspace, a state directory or an executable root during the session is visible inside until
  the session restarts, as a file added during a per-call box's run is. Its value still cannot
  leave except through the broker's routes, which never lend a key to a host the route does not
  name.
- The broker closes a session 12 hours after it opens, as for any contained call, and an envelope
  does not renew it. A harness session that runs longer loses its network until it is restarted;
  it never gains access the broker would refuse.
- A harness that needs a refreshable credential file, or ignores its proxy variables, does not get
  the envelope. Its label stays on the next route its profile names.
- A linked worktree is not offered the envelope yet: its shared Git directory would need a second
  session overlay, synced under the shared-directory denials the per-call box already applies.
- The envelope is Linux-only. The strict provider (GSB-T211) supplies an envelope on macOS by running
  this same envelope inside a lightweight Linux virtual machine, in its own record.

## Rejected alternatives

- **Bind the live workspace read-write and mask protected paths read-only.** A bind can cover a
  path that exists. It cannot cover a protected name created later at an arbitrary depth, which is
  the case the overlay check exists for.
- **Nested per-call boxes inside the envelope.** Nesting needs user namespace creation inside the
  envelope, which some distributions restrict, and it adds no denial the session overlay lacks.
- **Seccomp user notification on file system calls.** A supervisor deciding each `open` or
  `rename` from its path arguments races the process that supplied them.
