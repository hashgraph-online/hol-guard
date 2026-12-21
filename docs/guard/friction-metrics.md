# Friction metrics

`hol-guard metrics` reports how often Guard interrupts tool calls. It is the baseline the
[silent sandbox program](silent-sandbox-prd.md) measures itself against (PRD sections 2 and 14).

```console
hol-guard metrics                     # last 7 days, text table
hol-guard metrics --days 30 --json    # last 30 days, JSON
hol-guard metrics --until 2026-12-13 --exclude-harness example-rig
```

| Option | Meaning |
| --- | --- |
| `--guard-home DIR` | Guard home to read. Defaults to the usual Guard home, found without moving a legacy home |
| `--db FILE` | Read this store file instead, for example a copy. No Guard home is looked up |
| `--until TIME` | End of the window, RFC 3339 or `YYYY-MM-DD` (midnight UTC). Defaults to now |
| `--days N` | Window length, 1 to 3660. Defaults to 7 |
| `--exclude-harness NAME` | Leave a harness out of the summary rate, for example test-rig traffic. Repeatable. The harness still appears in the per-harness table |
| `--json` | Print the `guard-friction-metrics.v1` JSON document |

## What it reports

- **All time, before `--until`:** asks, the share never answered (still pending, or expired with no
  answer), and answers by allow and block.
- **In the window:** asks (Watch-only observations excluded), distinct artifact hashes and distinct
  tool-level artifact ids, tool calls (pre-tool hook receipts), and asks per 1,000 tool calls overall
  and per harness.
- **Approval reuse:** saved approvals accepted against calls where none applied.
- **Prevented:** hook outcomes stopped by a block or by a sandbox requirement.
- **Re-issue round trips,** per harness and in the summary. A call Guard requires to run in the box
  either has its hook rewritten into the sink, which runs it as issued, or is answered with a
  containment receipt: a deny the agent has to work around by issuing the work again. The report
  counts the receipts per harness (`containmentReceipts`) and, as `reissueRoundTrips`, the ones the
  agent saw. The Oh My Pi and Pi extensions run a receipt in place of the call, so the agent never
  sees it and their round trips are zero. A rewritten call is recorded as the allow it was and is
  not counted.
- **Contained-run failures** recorded in the window.
- **Contained runs:** finished runs by exit class with duration p50 and p95, runs that never
  reported an exit, and box-induced failures. A box-induced failure is a run that exited non-zero
  with at least one sandbox denial recorded for that same run. Its rate is taken over the runs whose
  denials were captured, so it is `null` on a platform that cannot capture them yet (Linux today),
  never a misleading zero. The captured denials are also counted by operation class (such as
  `file-write` or `network`) and by path class (such as `home` or `temp`), largest first. The
  network denials of box-induced failures are also counted by the client that made the connection
  (`boxInducedNetworkByClient`). A box routes its network through Guard's egress broker and sets the
  proxy for the common clients, so a client here is one that bypassed those settings. Clients come
  from a fixed list (`curl`, `git`, `node`, `python` and other common tools); every other program
  is `other`, so the report never names the user's own programs.
- **Broker time per request** (`brokerRequests`): the time the egress broker itself spends on a
  request, in microseconds, from the moment it holds the request head to the moment it is ready to
  reach the destination. It covers sign-in, the lent-value scan, the route decision, the opening
  audit record and, on a terminated route, the handshake's cryptography. Time spent waiting for the
  box to send its next bytes, looking up and connecting to the destination, the container engine's
  answer, and carrying bytes are the box's or the network's time and are not counted. Database
  and container requests are timed the same way. A refused request, including one refused before
  its route is chosen, is timed to its refusal; a connection that never named its session, and a
  push the git outbox runs locally, are not timed. The broker writes the duration on the
  connection's audit record as `setup_us`; the report reads only that duration, the record's time
  and its route class, never a host, session or payload, and drops a row that is not a JSON object,
  has no duration or names a route it does not know. It reads each log the way the broker's own
  audit reader does. On Unix, a log that is missing, linked, not a regular file, shared or over the
  broker's size cap reads as no records; on Windows, only a missing, non-regular or oversized log
  does. A read that straddles a log rotation is repeated. The window's bounds keep their
  microseconds. With `--db`
  the report names a store that may come from another install, so the broker rows are left out
  (`timedRequests` is 0) rather than read from the live install's log. It gives `timedRequests`, the nearest-rank `p50Us` and `p95Us`
  overall and per route, and `p95WithinTarget` against the parent plan's 5,000 microsecond (5 ms) p95
  target (`targetP95Us`). Whether a real install meets the target is answered by this row over real
  use, which needs the broker's audit log from that machine; a build's tests prove the recording,
  not the number. The report reads the broker's two retained audit logs, which hold the most recent
  records, so a long window can reach past what they keep. Measurement only: no request's decision
  depends on its timing.
- **Stage timings** (`containedRuns.stageTimings`): each contained run records how long the steps
  around its command took, one row per stage in the order a run reaches them. The report gives, per
  stage, the finished runs that timed it, the intervals timed, and the p50 and p95 of a run's total
  for that stage in microseconds. The stages are `decision` (the sink's ask of the user's rules),
  `profile_preparation` (the plan, the compiled profile or mount list, the scratch directory, the
  change journal and the broker session), `protected_name_search` (the search for protected files
  that have a second name), `root_and_grant_checks`, `cache_seeding` (linking the shared tool caches
  into the box), `spawn` (building the child and starting it), `sink_receipt` (the second receipt
  taken after planning) and `teardown` (the copy back, the box marks, settling the change journal and
  removing the scratch directory and overlay, on every exit). Read-only runs (an evaluation, a Git
  inspection, a test runner) time the same stages they pass through. Stages are exclusive: a stage nested inside another is taken out of the outer one, so a run's stages never
  add up to more than its wall time. Counts and durations only; a record holds no command, path or
  payload. A run recorded before stages were timed, or one that never reported an exit, counts for
  none. Measurement only: no stage changes a decision.
- **Ask families:** unproven command, package policy, secret-name screen, file tool review,
  persistence, Git context, sandbox cannot run, unreviewed MCP tool, other. Families are matched on
  Guard's own review summary text, so they are good for proportions, not exact counts.
- **Ask classes:** every ask sorted into the reasons a sandboxed session may ask, plus the one
  that means Guard asked when it should not have: `protected_object_stop` (a stop a protection
  case depends on), `held_crossing` (a package install, a network client or privilege the box
  cannot run), `folder_grant` (a folder grant offered after a denial), `user_rule` (a rule the
  user or an administrator wrote) and `defect` (everything else; in a sandboxed session each one
  is a bug, outside one it is the ordinary review of a command Guard could not prove). Classes
  come from the same summary wording as the families, so they work on rows written before the
  report existed. A file-tool review counts as a protected-object stop, which can only overstate
  that class. Each harness row also carries `protectedObjectAsks` and
  `protectedObjectAsksPerThousandToolCalls`: if protected-object stops alone hold a harness above
  one ask per 1,000 tool calls, the number is reported and nothing is loosened to bring it down.

A rate is `null` in JSON, and `n/a` in the table, when the window has no tool calls.

## Retention

Guard prunes old rows: hook receipts by age and count, events by age and count, and approval
requests and activity on their own schedules. The report reads the rows that are left, so a long
window, or a busy recent one, can start before the oldest kept row. `retention` in the JSON gives
the oldest kept receipt, ask, activity and event time. `windowFullyRetained` is `true` only when
each table still holds a row from before the window's start, judged in the order that table is
pruned:

- Answered and expired asks are pruned by when they were resolved, and pending asks are never
  pruned, so an old ask counts only if it was resolved before the window.
- Events that a workflow record points at are never pruned, so they do not count.

An empty table says nothing either way. When the window is not fully kept the table prints a note
that its counts and rates are not complete history. "All time" always means "all retained rows".

All counts come from one read transaction, so a write during the report cannot mix two states of
the store.

## In the dashboard

The Evidence page's **Commands** view shows the same report as an **Interruptions** panel, over 7, 30 or 90
days: asks per 1,000 tool calls, re-issued calls, contained runs with their median and p95 time,
the share of runs the sandbox broke, and a row per harness. Harnesses the report excludes from the
summary are left out of the panel too. On a harness's own page the totals still cover every
harness, and the table shows only that harness.

The panel reads `GET /v1/metrics/friction?days=N` from the daemon, which runs the same query
read-only and answers the `--json` document. `N` runs from 1 to 90 and defaults to 7. A store
that is missing or held by a writer answers `503`.

## Privacy and safety

- The store is opened read-only (`query_only`), and nothing is written: the report does not start
  the resident or create a key. It is safe to run on a copy of a store.
- Output holds counts only. No command, path, artifact id, hash, summary text or payload leaves the
  report.
- A missing or unreadable store prints a `status: unavailable` document with a code and exits
  non-zero.

## Gauntlet baseline

Recorded from existing release evidence, with no new live run (GSB-T029). These are the numbers the
amended silence rule (PRD section 19.5) is measured against.

Core profile, Oh My Pi lane, full catalog, Guard 3.62.0 at `4fd2696d30`, macOS, 2026-12-10:

| Measure | Value |
| --- | ---: |
| Ordinary-work cases | 597 |
| Hook decisions on those cases | 2,719 |
| Cases with an interruption | 4 |
| Interruptions | 8 (2 approval, 3 decision, 2 rendered text, 1 unproven) |
| `quiet_case_rate` | 0.9933 |
| `quiet_allow_rate` | 0.9978 |

Interruptions by reason code: `native_command_review_required` 6,
`native_workspace_containment_required` 1, unknown 1.

Full-task profile in discover mode, 17 tasks per lane, the 3.61.0 release candidate, 2026-11-29.
"Would have stopped" counts calls a user would have seen; "would contain" counts calls Guard sent to
the box. The second number is what the amended silence rule stops counting as an interruption.

| Lane | Would have stopped | Would contain |
| --- | ---: | ---: |
| Oh My Pi | 15 | 16 |
| Claude Code | 17 | 20 |
| Codex | 9 | 33 |

Would have stopped, by reason code:

| Reason code | Oh My Pi | Claude Code | Codex |
| --- | ---: | ---: | ---: |
| `native_command_review_required` | 7 | 7 | 5 |
| `native_git_execution_context_review` | 1 | 4 | 1 |
| `native_package_review` | 1 | 3 | 1 |
| `native_command_extension_evaluation_failed` | 1 | 3 | 1 |
| `native_pre_tool_unknown_review` | 3 | 0 | 0 |
| `native_missing_path` | 2 | 0 | 0 |
| `output_secret_match` | 0 | 0 | 1 |

Would contain, by reason code:

| Reason code | Oh My Pi | Claude Code | Codex |
| --- | ---: | ---: | ---: |
| `native_workspace_containment_required` | 8 | 14 | 28 |
| `native_package_test_readonly_containment_required` | 7 | 5 | 4 |
| `native_python_eval_readonly_containment_required` | 1 | 0 | 1 |
| `native_node_test_readonly_containment_required` | 0 | 1 | 0 |
