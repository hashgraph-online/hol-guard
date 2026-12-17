# ADR 0024: macOS mechanism for repository host-trigger files

Status: accepted. Decides hard problem H7 of the [silent sandbox program](../silent-sandbox-prd.md)
for macOS. Linux uses an overlay at the same path and is not covered here.

## Context

Host tools run repository metadata without being asked. A plain `git status` on the host runs the
program named by `core.fsmonitor`. `git add` runs a `filter.<name>.clean` program selected by
`.gitattributes`. `git commit` runs hooks. A box that can write `.git/config`, `.git/hooks`,
`.git/info/attributes` or `.gitattributes` can therefore make the user's next host git command run
code outside the box. That breaks security invariant S4.

The requirement is structural: detect-and-revert alone is not acceptable, because the host can run
the planted program between the write and the revert. The box still has to run ordinary git:
commit, branch, fetch, push, stash, rebase, worktree, gc.

## Spike

A disposable spike ran each candidate against a fresh synthetic repository with an empty global and
system git configuration, under `sandbox-exec` on macOS. Real-checkout timing used a shared clone of
a repository with about 16,600 tracked files.

### Candidate A: Seatbelt deny on host-trigger files, broker-applied configuration writes

The box profile denies writes to `.git/config`, `.git/config.lock`, `.git/config.worktree`,
`.git/hooks/`, `.git/info/attributes` and `.gitattributes` (same-path deny, no extra copies).

| Operation in the box | Result |
| --- | --- |
| commit, branch, checkout without tracking, stash, worktree add, gc, rebase | Works |
| fetch, push | Works (`push -u` pushes, then warns that it could not record the upstream) |
| `checkout --track`, `branch --set-upstream-to` | Fails: cannot write upstream configuration |
| `remote add`, `git config <key>` | Fails |
| `pull` with no recorded upstream | Fails with git's own "no tracking information" message |
| write a hook | Fails |

Cost: none measurable. The deny is part of the profile already compiled per call.

### Candidate A2: allow the lock, deny the rename

Leaves `.git/config.lock` for the broker to read and apply. Rejected: git cannot clean up the lock,
so the next host `git config` fails with "File exists" until something removes it, and the
harvested lock mixes wanted and unwanted keys.

### Candidate B: staged workspace with promotion

The box works on a copy-on-write clone and the broker promotes classified changes back. Ordinary
git works in the stage, including configuration and hooks (which land only in the stage). Rejected:
cloning the real-size checkout took about 5.8 seconds against a 30 ms entry budget, and the box's
working directory is no longer the workspace path, which breaks tools that record absolute paths.

### Candidate C: host-side wrapper

The box writes freely, and Guard wraps host git with overrides. Rejected: a box-written
`core.fsmonitor` ran on a plain host `git status`, and a wrapper that neutralized `core.fsmonitor`
and `core.hooksPath` still ran a box-written `filter.<name>.clean` selected by `.gitattributes`. The
set of execution-bearing keys is open-ended, and any host git outside the wrapper (an editor, a GUI
client) bypasses it.

## Decision

**Candidate A.** On macOS every box profile denies writes to the host-trigger files listed above,
for the workspace and for each linked worktree's git directory and the common git directory.

The box never writes repository configuration. The broker offers one closed write path for the
upstream keys ordinary workflows need, `branch.<name>.remote` and `branch.<name>.merge`, where
`<name>` is a branch that exists and the remote is one already configured. The broker writes them
on the host, outside the box. Every other configuration key, every hook and every attribute file is
a held crossing (`host-trigger.*` classes), previewed as a diff.

Box access for these files is the `host-trigger` path class, which `path-classes.v1` requires to be
`denied`.

The list is data. `guard-command/src/host_triggers.v1.json`, validated by
`contracts/effects/host-triggers.v1.schema.json`, names each surface: the git directory entries
(`hooks`, `config`, `config.worktree`, `config.lock`, `commondir`, `gitdir`, `info`, `modules`,
`worktrees`, `objects/info`), the workspace attribute file `.gitattributes`, editor task folders,
other version-control directories, the execution-bearing configuration keys and the two upstream
keys. The macOS box profile and the Linux workspace overlay both build their host-trigger denials
from it, so a new surface is a catalog change. When the catalog does not parse, Guard builds no
profile, so nothing runs in a box that lacks these denials.

**Included configuration is a host trigger too.** Git also reads every file an `include.path` or
`includeIf.<condition>.path` entry names, and a key set there runs on the host exactly as one set in
`.git/config` does: a writable included file can set `core.fsmonitor`, and the next host
`git status` runs it. Candidate A therefore keeps the existing rule in
`guard-command/src/pretool/workspace_git_config.rs`: when repository configuration includes a file
inside the repository, Guard does not compute a contained profile for it, and the call keeps its
review instead of running in the box. When the box ships, every included file Guard can resolve, at
any depth, joins the denied host-trigger set for that repository, and an include Guard cannot
resolve (an unknown base, a condition it does not evaluate, a target that does not exist yet) keeps
the repository out of the box, held as `host-trigger.config-include`. The box cannot add an include,
because it cannot write `.git/config` or `.git/config.worktree`. A regression test plants
`core.fsmonitor` in an included workspace file and checks that no host git command runs it.

## Consequences

- S4 holds for repository metadata on macOS by construction, with no write window.
- Tracking setup inside the box breaks until the broker write path ships: `checkout --track`,
  `push -u` (the push succeeds, the upstream is not recorded), `branch --set-upstream-to` and plain
  `pull` that relies on it. The box compatibility corpus measures how often this happens
  (pull request 2 of the program). If the broker path does not bring it under the box-induced
  failure target, the fallback is a narrow allow for exactly those two keys through a staged
  configuration fragment.
- The write path shipped with GSB-T142's first part. When git in the box prints "unable to write
  upstream branch configuration", the workspace sink reads the upstream from the command Guard
  reviewed, never from the run's output: `branch -u` and `--set-upstream-to`, `checkout -b` and
  `switch -c` with a remote-tracking start point, `checkout --track`, and `push -u`. It records the
  two keys on the host with the trusted git and no system or global configuration. It does this
  only when the branch exists, the remote is already configured, and a tracked start point is that
  remote's remote-tracking branch. The run's exit code is unchanged, and the agent sees one line
  saying the upstream was recorded. A command that changes directory, uses a global option such as
  `-C`, or sets a variable gets no write.
- `remote add` and arbitrary `git config` from the box become held crossings. They are rare in
  agent sessions and the preview is a small diff.
- The `git config` held crossing shipped with GSB-T142's second part. When git in the box prints
  "could not lock config file" and the command Guard reviewed is one plain `git config [--local]
  <key> <value>` or `git config set [--local] <key> <value>` call, or one plain `git remote add
  <name> <url>`, the sink binds the change to its diff as class `host-trigger.write.held`. The key is
  the repository and the change, so Always allow covers exactly that setting in that repository. The payload is the value it
  replaces, so Allow once covers exactly that diff. A saved answer or a mission grant applies the
  change on the host with the trusted git, and the command then exits 0. Otherwise the sink records
  a review offering both choices, previewed as the key's old and new lines, and the identical
  command run again after it is allowed applies it. An unattended host records nothing. Keys that
  name a credential, values with a control character or a URL's user information, and keys that
  already hold several values are never offered, and a remote that already exists is left to git's
  own error. Hooks and attribute files are still refused: the box lets none of their content
  through, so there is no diff to bind.
- The deny is the same mechanism the box already uses, so it adds no entry latency.

## Alternatives considered

Candidates A2, B and C above.
