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

Linux, one hosted-runner scripted shard (35 contained runs), median and 95th percentile ms:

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

- GSR-T025. The sink asked the resident twice for the same call: once for the decision and once
  for the receipt after planning. The receipt now reuses an answer for the identical call that
  finished less than 250 ms earlier in the same process. A different call, a stale answer or any
  other stage asks again, so no command runs without a finished check of the user's rules. On Linux the
  sink receipt stage now has a median under 1 ms; on macOS it was 50 ms before the change.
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
- Windows: no box exists to time (see below).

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
  a contained run on a workspace profile, two with an executable-denial record. The stored record keeps no
  message, so the cause of each is not attributable from it. The likely cause is an executable the
  box would not run; the Linux launcher and the lane now record the refused step and a cause
  code, so the next recorded runs name it. No mapping to a sentence was added without that data.
- GSR-T037 (pseudo-terminal) and T038 (root suggestions): not started. Each is a new user-facing
  capability, not a fix to an existing failure. They stay open.
- GSR-T033 and T105: need a live lane to settle. They stay open with the causes above.

## Windows (GSR-T100 to T103)

The Windows box in ADR 0031 needs an AppContainer runner with a projected or staged layer, a
journal on it, and a conformance lane on a Windows host. None of it can be proven in this
pull request: the hosted Windows runner has no box to run the corpus against, and the offline
Windows machine is not reachable from CI. What is in place:

- The box overhead report names Windows as having no box to time and gates nothing for it, so
  GSR-T103's benchmark has a place to land when the box exists.
- `enforcement_mode::platform_has_box` keeps returning false for Windows, so no Windows pair can
  enter a default-on or enforced list. The lists stay empty.
- GSR-T100 to T102 stay open. The scripted coverage report's Windows column stays empty.

## Consequences

Linux and macOS speed work stops at the receipt merge until a stage list shows a piece whose
invalidation can be proved. The floors are written down instead of hidden.
