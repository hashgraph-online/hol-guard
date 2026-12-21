//! `hol-guard metrics`: a read-only report of how often Guard interrupts the
//! person, built from the local Guard store.
//!
//! The report is the baseline the silent sandbox program measures against:
//! asks per 1,000 tool calls per harness, the share of asks never answered,
//! saved-approval reuse, prevented outcomes, recorded contained-run failures
//! and ask families. It prints aggregate counts only. No command text, path,
//! artifact name, workspace or request identifier leaves this module, and the
//! store is opened read-only so the report cannot change what it measures.

use std::io::Write;
use std::path::PathBuf;

use chrono::{DateTime, Duration, NaiveDate, SecondsFormat, Utc};
use guard_command::harness_delivery as delivery;
use serde_json::{json, Value};

#[path = "friction_metrics_broker.rs"]
mod broker;
#[path = "friction_metrics_classes.rs"]
mod classes;
#[path = "friction_metrics_health.rs"]
mod health;
#[path = "friction_metrics_query.rs"]
mod query;
#[path = "friction_metrics_rung.rs"]
mod rung;
#[path = "friction_metrics_snapshot.rs"]
mod snapshot;
#[path = "friction_metrics_stages.rs"]
mod stages;

pub(crate) use health::contained_runs as contained_run_health;
pub(crate) use health::friction_report;

/// The longest window the dashboard's friction read accepts, in days.
pub(crate) const DASHBOARD_MAX_DAYS: i64 = 90;
pub(crate) const DASHBOARD_DEFAULT_DAYS: i64 = DEFAULT_DAYS;
#[cfg(test)]
#[path = "friction_metrics_tests.rs"]
mod tests;

pub(crate) const COMMAND: &str = "metrics";

const SCHEMA: &str = "guard-friction-metrics.v1";
const STORE_FILE: &str = "guard.db";
const DEFAULT_DAYS: i64 = 7;
const MAX_DAYS: i64 = 3_660;

const USAGE: &str = "usage: hol-guard metrics [-h] [--guard-home GUARD_HOME] [--db FILE] \
[--until TIME] [--days N] [--exclude-harness NAME] [--snapshot | --from-snapshots] [--json]";

const HELP: &str =
    "\n\nReport how often Guard interrupts tool calls, from the local Guard store.\n\
The store is opened read-only and the report holds aggregate counts only.\n\n\
options:\n\
  --guard-home DIR       Guard home whose guard.db is read\n\
  --db FILE              read this store file instead, for example a copy\n\
  --until TIME           end of the window, RFC 3339 or YYYY-MM-DD (default: now)\n\
  --days N               length of the window in days (default: 7)\n\
  --exclude-harness NAME leave a harness out of the summary rate, for example one\n\
                         that also carries test-rig traffic (repeatable)\n\
  --snapshot             save a snapshot of each finished day the store still holds\n\
                         completely, to keep for long windows (needs --guard-home)\n\
  --from-snapshots       report the window from saved snapshots only\n\
  --json                 print the report as JSON\n";

/// One parsed command line.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Options {
    pub(super) guard_home: Option<String>,
    pub(super) db: Option<String>,
    pub(super) until: Option<String>,
    pub(super) days: Option<i64>,
    pub(super) exclude: Vec<String>,
    pub(super) json: bool,
    pub(super) snapshot: bool,
    pub(super) from_snapshots: bool,
    pub(super) help: bool,
}

/// The report window as store-comparable text, inclusive start, exclusive end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Window {
    pub(super) since: String,
    pub(super) until: String,
    pub(super) days: i64,
}

/// Run `metrics` with the arguments after it; the process exit code.
pub(crate) fn run(argv: &[String]) -> i32 {
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let mut out = stdout.lock();
    let mut err = stderr.lock();
    let code = match parse(argv) {
        Ok(options) if options.help => {
            let _ = out.write_all(format!("{USAGE}{HELP}").as_bytes());
            0
        }
        Ok(options) => execute(&options, Utc::now(), &mut out, &mut err),
        Err(message) => {
            let _ = writeln!(err, "{USAGE}");
            let _ = writeln!(err, "hol-guard metrics: error: {message}");
            2
        }
    };
    let _ = out.flush();
    code
}

pub(super) fn parse(argv: &[String]) -> Result<Options, String> {
    let mut options = Options::default();
    let mut items = argv.iter();
    while let Some(item) = items.next() {
        let (name, inline) = match item.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name, Some(value.to_string())),
            _ => (item.as_str(), None),
        };
        let mut value = |label: &str| -> Result<String, String> {
            let found = match inline.clone() {
                Some(value) => Some(value),
                None => items.next().cloned(),
            };
            match found {
                Some(value) if !value.is_empty() && !value.starts_with("--") => Ok(value),
                _ => Err(format!("argument {label}: expected one argument")),
            }
        };
        match name {
            "-h" | "--help" => options.help = true,
            "--json" => options.json = true,
            "--snapshot" => options.snapshot = true,
            "--from-snapshots" => options.from_snapshots = true,
            "--guard-home" => options.guard_home = Some(value(name)?),
            "--db" => options.db = Some(value(name)?),
            "--until" => options.until = Some(value(name)?),
            "--days" => {
                let raw = value(name)?;
                let days = raw
                    .parse::<i64>()
                    .ok()
                    .filter(|days| (1..=MAX_DAYS).contains(days))
                    .ok_or_else(|| format!("argument --days: expected 1 to {MAX_DAYS}"))?;
                options.days = Some(days);
            }
            "--exclude-harness" => options.exclude.push(value(name)?),
            _ => return Err("unrecognized arguments".to_string()),
        }
    }
    Ok(options)
}

pub(super) fn window(options: &Options, now: DateTime<Utc>) -> Result<Window, String> {
    let until = match options.until.as_deref() {
        None => now,
        Some(raw) => parse_time(raw).ok_or("argument --until: expected RFC 3339 or YYYY-MM-DD")?,
    };
    let days = options.days.unwrap_or(DEFAULT_DAYS);
    let since = until - Duration::days(days);
    Ok(Window {
        since: store_time(since),
        until: store_time(until),
        days,
    })
}

fn parse_time(raw: &str) -> Option<DateTime<Utc>> {
    if let Ok(parsed) = DateTime::parse_from_rfc3339(raw) {
        return Some(parsed.with_timezone(&Utc));
    }
    let date = NaiveDate::parse_from_str(raw, "%Y-%m-%d").ok()?;
    Some(date.and_hms_opt(0, 0, 0)?.and_utc())
}

/// The store writes `YYYY-MM-DDTHH:MM:SS.ffffff+00:00`. A bound in the same
/// form compares correctly against it as text and keeps the fraction of a
/// second the caller gave.
fn store_time(value: DateTime<Utc>) -> String {
    value
        .to_rfc3339_opts(SecondsFormat::Micros, false)
        .replace('Z', "+00:00")
}

fn store_path(options: &Options) -> Option<PathBuf> {
    if let Some(db) = options.db.as_deref() {
        return Some(PathBuf::from(db));
    }
    options
        .guard_home
        .as_deref()
        .map(|home| PathBuf::from(home).join(STORE_FILE))
}

fn execute(options: &Options, now: DateTime<Utc>, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let window = match window(options, now) {
        Ok(window) => window,
        Err(message) => {
            let _ = writeln!(err, "{USAGE}");
            let _ = writeln!(err, "hol-guard metrics: error: {message}");
            return 2;
        }
    };
    if options.snapshot || options.from_snapshots {
        return snapshot::execute(options, &window, now, out, err);
    }
    let Some(path) = store_path(options) else {
        return unavailable(out, err, options.json, "guard_store_unavailable");
    };
    // `--db` names a store that may come from another install: the live
    // broker log under `--guard-home` would then be a different install's.
    let broker_home = options
        .guard_home
        .as_deref()
        .filter(|_| options.db.is_none())
        .map(std::path::Path::new);
    if let Some(home) = broker_home {
        crate::sandbox_switch_cli::note_rungs(home);
    }
    // The rung split is read in the same transaction as the counts, so the
    // two agree while Guard keeps writing.
    let (counts, by_rung) = match query::collect_path_with(&path, &window, |connection| {
        Ok(broker_home.map_or(serde_json::Value::Null, |home| {
            rung::report_split(connection, home, &window, &options.exclude)
        }))
    }) {
        Ok(read) => read,
        Err(code) => return unavailable(out, err, options.json, code),
    };
    let mut report = report(&counts, &window, &options.exclude);
    if let Some(home) = broker_home {
        snapshot::keep(&path, home, now);
    }
    report["inWindow"]["brokerRequests"] =
        broker::to_json(broker_home, &window.since, &window.until);
    report["inWindow"]["byRung"] = by_rung;
    if options.json {
        let _ = writeln!(out, "{report}");
    } else {
        let _ = out.write_all(render(&report).as_bytes());
    }
    0
}

fn unavailable(out: &mut dyn Write, err: &mut dyn Write, json: bool, code: &str) -> i32 {
    if json {
        let _ = writeln!(
            out,
            "{}",
            json!({"schema": SCHEMA, "status": "unavailable", "code": code})
        );
    } else {
        let _ = writeln!(
            err,
            "hol-guard metrics: the Guard store could not be read ({code})."
        );
    }
    1
}

fn per_thousand(part: u64, whole: u64) -> Value {
    if whole == 0 {
        return Value::Null;
    }
    let rate = (part as f64) * 1000.0 / (whole as f64);
    json!((rate * 10.0).round() / 10.0)
}

fn share(part: u64, whole: u64) -> Value {
    if whole == 0 {
        return Value::Null;
    }
    json!(((part as f64) / (whole as f64) * 1000.0).round() / 1000.0)
}

fn report(counts: &query::Counts, window: &Window, exclude: &[String]) -> Value {
    let mut harnesses = Vec::new();
    let (mut summary_asks, mut summary_calls) = (0_u64, 0_u64);
    let mut summary_reissues = 0_u64;
    for (harness, row) in &counts.harnesses {
        let excluded = exclude.iter().any(|name| name == harness);
        // A receipt reaches the agent as a deny it has to work around unless
        // the harness's extension runs it in place. On a hook-rewrite harness
        // a receipt is the fallback for a call the rewrite did not take.
        let reissues = if delivery::receipt_runs_without_reissue(harness) {
            0
        } else {
            row.containment_receipts
        };
        if !excluded {
            summary_asks += row.asks;
            summary_calls += row.tool_calls;
            summary_reissues += reissues;
        }
        harnesses.push(json!({
            "harness": harness,
            "delivery": delivery::label(harness),
            "toolCalls": row.tool_calls,
            "asks": row.asks,
            "asksPerThousandToolCalls": per_thousand(row.asks, row.tool_calls),
            "containmentReceipts": row.containment_receipts,
            "reissueRoundTrips": reissues,
            "excludedFromSummary": excluded,
            "protectedObjectAsks": row.protected_asks,
            "protectedObjectAsksPerThousandToolCalls": per_thousand(
                row.protected_asks,
                row.tool_calls,
            ),
        }));
    }
    let all = &counts.all_time;
    let families: Vec<Value> = counts
        .families
        .iter()
        .map(|(family, asks)| json!({"family": family, "asks": asks}))
        .collect();
    let classes: Vec<Value> = counts
        .classes
        .iter()
        .map(|(class, asks)| json!({"class": class, "asks": asks}))
        .collect();
    let retained = &counts.retained;
    // Covered only when every table still holds a row from before the window
    // starts, in the order its maintenance prunes it. An empty table says
    // nothing either way, so it does not count.
    let covered = [
        &retained.receipts_from,
        &retained.asks_pruned_to,
        &retained.activity_from,
        &retained.events_from,
    ]
    .into_iter()
    .flatten()
    .all(|oldest| oldest.as_str() <= window.since.as_str());
    json!({
        "schema": SCHEMA,
        "status": "ok",
        "window": {"since": window.since, "until": window.until, "days": window.days},
        "retention": {
            "receiptsFrom": retained.receipts_from,
            "asksFrom": retained.asks_from,
            "activityFrom": retained.activity_from,
            "eventsFrom": retained.events_from,
            "windowFullyRetained": covered,
        },
        "allTime": {
            "asks": all.asks,
            "neverAnswered": all.unanswered,
            "neverAnsweredShare": share(all.unanswered, all.asks),
            "answeredAllow": all.allow,
            "answeredBlock": all.block,
        },
        "inWindow": {
            "asks": counts.window_asks,
            "distinctArtifactHashes": counts.distinct_hashes,
            "distinctArtifactIds": counts.distinct_ids,
            "toolCalls": counts.harnesses.values().map(|row| row.tool_calls).sum::<u64>(),
            "summary": {
                "asks": summary_asks,
                "toolCalls": summary_calls,
                "asksPerThousandToolCalls": per_thousand(summary_asks, summary_calls),
                "reissueRoundTrips": summary_reissues,
                "excludedHarnesses": exclude,
            },
            "harnesses": harnesses,
            "approvalReuse": {
                "accepted": counts.reuse_accepted,
                "notApplicable": counts.reuse_not_applicable,
                "other": counts.reuse_other,
            },
            "prevented": {
                "block": counts.prevented_block,
                "sandboxRequired": counts.prevented_sandbox,
                "other": counts.prevented_other,
            },
            "containedRunFailures": counts.contained_failures,
            "containedRuns": {
                "finished": counts.contained_runs.by_class.iter().map(|(_, n)| n).sum::<u64>(),
                "byExitClass": counts
                    .contained_runs
                    .by_class
                    .iter()
                    .map(|(class, n)| ((*class).to_string(), json!(n)))
                    .collect::<serde_json::Map<String, Value>>(),
                "durationMs": {
                    "p50": counts.contained_runs.duration_p50_ms,
                    "p95": counts.contained_runs.duration_p95_ms,
                },
                "unfinished": counts.contained_runs.unfinished,
                "stageTimings": stages::to_json(&counts.contained_runs.stages),
                "denials": {
                    "capturedRuns": counts.contained_runs.captured,
                    "runsWithDenials": counts.contained_runs.with_denials,
                    "boxInducedFailures": counts.contained_runs.box_induced,
                    "boxInducedFailureRate": share(
                        counts.contained_runs.box_induced,
                        counts.contained_runs.captured,
                    ),
                    "byOperation": counts.contained_runs.denials_by_operation,
                    "byPath": counts.contained_runs.denials_by_path,
                    "boxInducedNetworkByClient":
                        counts.contained_runs.box_induced_network_by_client,
                },
            },
            "askFamilies": families,
            "askClasses": classes,
        },
    })
}

fn number(value: &Value) -> String {
    match value {
        Value::Null => "n/a".to_string(),
        other => other.to_string(),
    }
}

pub(super) fn render(report: &Value) -> String {
    let all = &report["allTime"];
    let win = &report["inWindow"];
    let mut text = format!(
        "Guard friction report, {} to {} ({} days)\n\n",
        report["window"]["since"].as_str().unwrap_or(""),
        report["window"]["until"].as_str().unwrap_or(""),
        report["window"]["days"],
    );
    if report["retention"]["windowFullyRetained"] == json!(false) {
        text.push_str(
            "Note: the store no longer holds every row from this window, so its counts \
and rates are not complete history.\n\n",
        );
    }
    text.push_str(&format!(
        "All time: {} asks, {} never answered ({}), {} answered allow, {} answered block\n",
        all["asks"],
        all["neverAnswered"],
        number(&all["neverAnsweredShare"]),
        all["answeredAllow"],
        all["answeredBlock"],
    ));
    text.push_str(&format!(
        "Window: {} asks, {} distinct artifact hashes, {} distinct artifact ids, {} tool calls\n",
        win["asks"], win["distinctArtifactHashes"], win["distinctArtifactIds"], win["toolCalls"],
    ));
    text.push_str(&format!(
        "Summary rate: {} asks per 1,000 tool calls, {} re-issue round trips\n\nPer harness:\n",
        number(&win["summary"]["asksPerThousandToolCalls"]),
        win["summary"]["reissueRoundTrips"],
    ));
    for row in win["harnesses"].as_array().into_iter().flatten() {
        let mark = if row["excludedFromSummary"].as_bool() == Some(true) {
            " (excluded)"
        } else {
            ""
        };
        text.push_str(&format!(
            "  {:<14} {:>8} calls {:>6} asks {:>8} per 1,000 {:>6} re-issues  {}{mark}\n",
            row["harness"].as_str().unwrap_or(""),
            row["toolCalls"],
            row["asks"],
            number(&row["asksPerThousandToolCalls"]),
            row["reissueRoundTrips"],
            row["delivery"].as_str().unwrap_or(""),
        ));
    }
    let reuse = &win["approvalReuse"];
    let prevented = &win["prevented"];
    text.push_str(&format!(
        "\nSaved-approval reuse: {} accepted, {} not applicable\n\
Prevented: {} by block, {} sandbox required\n\
Recorded contained-run failures: {}\n",
        reuse["accepted"],
        reuse["notApplicable"],
        prevented["block"],
        prevented["sandboxRequired"],
        win["containedRunFailures"],
    ));
    let runs = &win["containedRuns"];
    let class = |name: &str| runs["byExitClass"][name].clone();
    text.push_str(&format!(
        "Finished contained runs: {} ({} success, {} failure, {} not runnable, {} signal), \
duration p50 {} ms, p95 {} ms; {} never reported an exit\n\
Box-induced failures: {} of {} runs with captured denials (rate {})\n",
        runs["finished"],
        class("success"),
        class("failure"),
        class("not_runnable"),
        class("signal"),
        number(&runs["durationMs"]["p50"]),
        number(&runs["durationMs"]["p95"]),
        runs["unfinished"],
        runs["denials"]["boxInducedFailures"],
        runs["denials"]["capturedRuns"],
        number(&runs["denials"]["boxInducedFailureRate"]),
    ));
    text.push_str(&stages::render(&runs["stageTimings"]));
    text.push_str(&stages::render_denials(&runs["denials"]));
    text.push_str(&rung::render(&win["byRung"]));
    if !win["brokerRequests"].is_null() {
        text.push_str(&broker::render(&win["brokerRequests"]));
    }
    text.push_str("\nAsk classes:\n");
    for row in win["askClasses"].as_array().into_iter().flatten() {
        text.push_str(&format!(
            "  {:<24} {}\n",
            row["class"].as_str().unwrap_or(""),
            row["asks"]
        ));
    }
    text.push_str("\nAsk families:\n");
    for row in win["askFamilies"].as_array().into_iter().flatten() {
        text.push_str(&format!(
            "  {:<20} {}\n",
            row["family"].as_str().unwrap_or(""),
            row["asks"]
        ));
    }
    text
}
