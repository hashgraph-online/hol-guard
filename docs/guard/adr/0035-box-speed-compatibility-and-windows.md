# ADR 0035: Box speed, box compatibility and Windows

Status: accepted. Records what the silent sandbox remediation plan's speed (GSR-T020 to T027),
compatibility (GSR-T030 to T039, T105) and Windows (GSR-T100 to T103) slices found, decided and
left open. Follows [ADR 0034](0034-linux-denial-capture.md) and [ADR 0031](0031-windows-workspace-write-box.md).

## Speed

### Where the time goes (GSR-T022)

Stage timers are stored on every finished contained run and read back by the scripted lane. The
ranking below is by median cost per run.

macOS, 19 stage-timed runs from one developer machine (the nightly macOS lane reports hosted
numbers once a baseline is recorded):

| Stage | Median ms |
| --- | --- |
| sink receipt | 50 |
| profile preparation | 43 |
| decision | 35 |
| teardown | 27 |
| spawn | 20 |

Linux, one hosted-runner scripted shard (35 contained runs) using the rejected cached-receipt prototype, median and 95th percentile ms:

| Stage | p50 | p95 |
| --- | --- | --- |
| decision | 99 | 192 |
| protected-name search | 57 | 87 |
| profile preparation | 45 | 577 |
| teardown | 19 | 107 |
| root and grant checks | 12 | 121 |
| spawn | 5 | 100 |
| cache seeding | 0.1 | 0.3 |
| sink receipt | 0.008 | 134 |

The added overhead of a command over its host twin on that shard was 276 ms at p50 and 1215 ms at
p95.

### What changed

- GSR-T025. Retain both live authority questions: the initial decision and the receipt after
  planning. An identical call can lose authority while planning, so the cached-receipt prototype
  is rejected. Its timing data above is historical, not proof of current behavior. A fresh
  receipt must bind the same evidence; missing authority or changed evidence refuses execution.
- Linux system folders. A system or runtime folder holding more entries than the grant budget no
  longer fails every run: the oversize subtree is left ungranted unless the executable, loader or
  a runtime root lies inside it.
- GSR-T026. The scripted report fails when p50 or p95 added overhead regresses past the recorded
  baseline by the margin in `ci/gauntlet/box_overhead_baseline.json`.

### Per-session preparation (GSR-T023, GSR-T024): not cached

No stage dominates. The three largest Linux stages are the decision (an authority round trip),
the protected-name search and profile preparation. Each cached piece the plan names would need
an invalidation event: a link created or removed under a readable root changes a file's link
count without changing any directory's modification time, so the only reliable event is a walk,
which costs about what the cached search costs. A cache that misses such a link leaves a
multi-link file readable that a fresh search would withhold. The plan forbids that and so does
this record. No cache was added, no cases for one were written, and the protected-name search is
not shortened or skipped.

### Floors (GSR-T027)

Both floors are above the 30 ms target and the target is unchanged.

- macOS: about 70 ms at best and 207 ms median over the five stages. Four of them cost 20 to 50 ms each.
- Linux: about 236 ms of stage time at p50 (decision 99, protected-name search 57, profile
  preparation 45, teardown 19, root and grant checks 12, spawn 5). The decision stage is the
  resident's round trip; shortening it means changing how the resident answers, not the box.
- Windows: no box existed to time when this was written (see the update below).

Options for the user, not taken here: a resident that holds the decision for the next call of the
same run (changes the approval binding, so out of scope), or a per-session withheld-name index
fed by file system events (a new watcher per platform).

## Compatibility

- GSR-T030 and T032. The Linux launch failed on the hosted runner for most contained Python and
  Node runs. The scripted lane now prints the refused step with the system's reason. The
  executable mount step retries with the flags the mount reports when the first remount is
  refused, and still demands no-exec afterwards, so a mount that cannot take it stays a failed
  launch. Cases that pass in the lane leave the known-gaps file; none is added.
- GSR-T031 and T035. Decided in ADR 0034: no helper, Linux stays at rung 0, the six protection
  cases stay listed. The 2.88 million denial lines on the sample machine are in all 110 captured
  runs, successes included, so they do not discriminate failures. They stay a count, not a row.
- GSR-T034. From 110 captured runs, no operation or path class has five box-induced failures, so
  no root or toolchain entry was added and nothing was widened. The classes seen were service
  lookup, system reads, device, temp and git-metadata paths.
- GSR-T036. A harness labeled hook-rewrite showed 612 re-issues in a week against 187 contained
  runs. 599 of the 612 are the sink's own receipt questions, logged as prevented calls, inside the
  window of a run, not re-issues by the agent. The friction report no longer counts a receipt
  inside a contained run's window; a regression test fails on the parent.
- GSR-T039. The "not runnable" class is exit 126 or 127. The five recorded runs are all 126 from
  a contained run on a workspace profile, two with an executable-denial record. The stored record
  keeps no message, so the cause of those five is not attributable. The sink's authorization
  refusal, which most of the class passes through, now carries its own cause code (below), and a
  failed run prints one plain sentence for each: what happened and what to do.
- Refusal sites (GSR-T039, and the Bun `contained_run_authorization_failed` entries). One reason
  code was raised from twenty places in the sink. Each now names its site with a fixed identifier
  (`Failure::unauthorized_at`), stored on the `contained_run_failed` event as `cause` (joined to
  the authority ask's own cause when it has one) and printed as a `Cause:` line that the lane
  reads. The table in `contained_workspace_sink_causes.rs` holds a sentence for every site, and a
  test fails when a site has none. The three Bun known-gap entries stay until a lane run shows
  which site Bun reaches.
- GSR-T038. After a failed contained run, the sink already asked the resident for one Allow once /
  Always allow review per folder the command named, skipping folders already decided and never
  admitting a protected location. The failed run now also tells the agent one sentence naming the
  folder (up to three, then a count) and the two choices; a unit test holds the exact text.
- GSR-T037. A command whose program needs a terminal (`tty`, `stty`, `tput`, `script`,
  `unbuffer`, or `ssh`, `docker`, `podman`, `kubectl` run or exec with `-t`) gets a new
  pseudo-terminal pair for the run. The sandboxed command holds the slave as its three streams;
  the sink copies the master into the run's output capture, so replay, shaping and the denial
  check are unchanged. It is never the user's terminal, nothing is written to the master, and a
  host that cannot make a pair runs the command as before. On macOS the profile may deny the
  terminal ioctls, in which case the command sees no terminal, as before; the lane proves it.
- GSR-T033 is left to the release-gate lane run, which installs the tools and decides the 13
  entries. T105's three probes need a live lane and stay open.

## Windows (GSR-T100 to T103)

The Windows box in ADR 0031 needs an AppContainer runner with a projected or staged layer, a
journal on it, and a conformance lane on a Windows host. None of it can be proven in this
pull request: the hosted Windows runner has no box to run the corpus against, and the offline
Windows machine is not reachable from CI. What is in place:

- The box overhead report named Windows as having no box to time and gated nothing for it, so that
  GSR-T103's benchmark had a place to land. See the update below.
- `enforcement_mode::platform_has_box` keeps returning false for Windows, so no Windows pair can
  enter a default-on or enforced list. The lists stay empty.
- GSR-T100 to T102 stay open. The scripted coverage report's Windows column stays empty.

### Update, 2026-12-31: Windows is measured

The Windows box shipped after this record was written, and Claude Code uses it by default there.
The hosted Windows scripted run now times it: every contained command in the shipped-default pass
is compared with the same command run outside the box, as on Linux and macOS, and the
`windows-box-overhead` job fails when the added time passes the recorded baseline and its margin.
The 30 ms target is the same as on the other platforms.

## Consequences

Linux and macOS speed work retains fresh receipt verification until a stage list shows a piece whose
invalidation can be proved. The floors are written down instead of hidden.
