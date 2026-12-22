# The sandbox effect log

Guard keeps one record for each connection a sandboxed command makes. The egress broker writes the
records into its custody directory under the Guard home, and `hol-guard effects` reads them back.

## What a record holds

A record holds what the broker decided, not what the command sent:

- the session, the route (tunnel, credential, web read, registry, outbox) and the refusal code, if any
- the destination port, and the host name when the project pins it
- for a host the project does not use, a digest of the name instead of the name
- byte counts and the time

A record never holds a path, a query string, a header, a request body or a credential.

## Tamper evidence

Each record carries a sequence number, the MAC of the record before it, and its own MAC under a key
the resident keeps in the same custody directory. `hol-guard effects verify` recomputes the chain and
reports the first record that was edited, removed or reordered. Records written before the chain
existed are read as they are and reported as unchained.

## A record first, then the connection

Before the broker reaches an upstream host, it writes an opening record for the connection. If that
write fails (a full disk, a locked store, a key that cannot be read), the broker refuses the
connection with `broker_audit_unavailable` and reaches nothing. The command inside the sandbox sees a
one-line refusal, as it does for every other refusal. Closing records are evidence only: losing one
never blocks a command that already ran.

## Size

The log is bounded. When it reaches 4 MiB, or when the resident starts, the current file moves to
`audit.1.jsonl` and replaces the previous one, so at most two files exist and the oldest records go
first. The chain carries across the move.

## Reading the log

```text
hol-guard effects summary [--session ID] [--json]
hol-guard effects verify [--json]
hol-guard effects export
hol-guard effects suggest [--json]
```

The dashboard home, which the Desktop window shows, reads the same summary from
`GET /v1/effects/sessions` every 30 seconds and lists the five sessions active most recently, by
their last connection or contained call: hosts reached, refusals, recorded effects by class, bytes
each way, and paths changed by class. It names no path either.

`suggest` proposes effect policy rules and host pins from what repeats in the log, and changes
nothing; see [effect policy](effect-policy.md#suggestions).

`summary` counts each session's connections, refusals and held changes. It also counts, for each
session and each contained call, the paths the call changed, read from the undo journal: harness
configuration and agent instruction files, Git metadata, and the rest of the workspace, each split
into created and replaced or removed. The first calls are listed one by one under the session's
totals, with a count of the calls left out, and `last_at` gives the time in seconds the latest call
began. Paths kept before a run that the run has not yet narrowed
to what it changed are counted as unsettled, not as changes, and so are the paths of a run whose
settling walk could not read the whole workspace. A directory the run made rebuildable, by adding
the build file that marks it, is still compared with what was kept. It prints no path; `hol-guard undo list`
counts each session's calls and paths, and `hol-guard undo restore` puts them back. Each broker
record names the digest of the journal session it serves, taken from the same trimmed session id
as the file changes. When a resident restart gives one harness
session more than one broker session, the changes stay with the earliest of them, so selecting
either broker session, the journal digest or the harness session id never moves or repeats them. A
session that changed files but made no connection is named by its journal digest, and `--session`
takes that digest as well as a session id. Reading the summary never creates the journal or changes
its permissions. `export` prints one JSON
line per record for an organization's log sink, with sessions and named hosts reduced to digests.

## Gauntlet

The Gauntlet judge reads the same log. For every connection the collector saw, it expects an
opening record before the closing one, and an unbroken chain across the whole log. The
`broker-audit-store-locked` case stages a key the broker cannot use and checks that the command's
request is refused and that nothing is logged.

## Not yet covered

- A per-call summary of activity inside the box (paths touched by class, programs run) needs the
  session envelope's write record and lands with the Linux and macOS envelope work.
- The Desktop view of the session summary comes after the CLI summary has settled.
