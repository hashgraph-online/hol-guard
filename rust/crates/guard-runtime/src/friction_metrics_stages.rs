//! Stage timers in the `hol-guard metrics` report.
//!
//! Each finished contained run carries how long each step around its command
//! took (see `guard_command::contained_stage_clock`): a count of intervals and
//! a total in microseconds per stage. This reads them from
//! `contained_run_finished` events and reports, for each stage, how many runs
//! timed it and the nearest-rank p50 and p95 of the per-run totals. Counts and
//! durations only: a record names a stage, never a command, a path or a
//! payload, and a stage name this build does not know is dropped with its run's
//! timers rather than passed through.

use guard_command::contained_stage_clock::{StageTimes, STAGES};
use rusqlite::{params, Connection};
use serde_json::{json, Value};

use super::query::percentile;

/// One stage over the finished runs that timed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::friction_metrics_cli) struct StageSummary {
    pub(in crate::friction_metrics_cli) stage: &'static str,
    /// Finished runs that timed the stage.
    pub(in crate::friction_metrics_cli) runs: u64,
    /// Intervals timed over those runs.
    pub(in crate::friction_metrics_cli) intervals: u64,
    /// Nearest-rank percentiles of a run's total for the stage, in
    /// microseconds.
    pub(in crate::friction_metrics_cli) p50_us: Option<u64>,
    pub(in crate::friction_metrics_cli) p95_us: Option<u64>,
}

/// Every stage's summary over the finished runs in the window, in the order a
/// run reaches them. A run recorded before stages were timed counts for none.
pub(in crate::friction_metrics_cli) fn summaries(
    connection: &Connection,
    since: &str,
    until: &str,
) -> rusqlite::Result<Vec<StageSummary>> {
    let mut statement = connection.prepare(
        "select json_extract(payload_json, '$.stages')
         from guard_events
         where event_name = 'contained_run_finished' and occurred_at >= ?1 and occurred_at < ?2
           and json_type(payload_json, '$.stages') = 'object'",
    )?;
    let mut totals: Vec<Vec<u64>> = vec![Vec::new(); STAGES.len()];
    let mut intervals = vec![0u64; STAGES.len()];
    let mut rows = statement.query(params![since, until])?;
    while let Some(row) = rows.next()? {
        let Some(text) = row.get::<_, Option<String>>(0)? else {
            continue;
        };
        let Ok(times) = serde_json::from_str::<StageTimes>(&text) else {
            continue;
        };
        for (index, stage) in STAGES.into_iter().enumerate() {
            let time = times.get(stage);
            if time.count > 0 {
                totals[index].push(time.micros);
                intervals[index] += u64::from(time.count);
            }
        }
    }
    Ok(STAGES
        .into_iter()
        .zip(totals)
        .zip(intervals)
        .map(|((stage, mut micros), intervals)| {
            micros.sort_unstable();
            StageSummary {
                stage: stage.name(),
                runs: u64::try_from(micros.len()).unwrap_or(u64::MAX),
                intervals,
                p50_us: percentile(&micros, 50),
                p95_us: percentile(&micros, 95),
            }
        })
        .collect())
}

/// The summaries as the report's JSON: one row per stage, in run order.
pub(in crate::friction_metrics_cli) fn to_json(stages: &[StageSummary]) -> Value {
    Value::Array(
        stages
            .iter()
            .map(|summary| {
                json!({
                    "stage": summary.stage,
                    "runs": summary.runs,
                    "intervals": summary.intervals,
                    "p50Us": summary.p50_us,
                    "p95Us": summary.p95_us,
                })
            })
            .collect(),
    )
}

/// The report's stage rows as text, or one line saying none were recorded.
pub(in crate::friction_metrics_cli) fn render(rows: &Value) -> String {
    let timed = |row: &Value| row["runs"].as_u64().unwrap_or(0) > 0;
    let rows = rows.as_array().map(Vec::as_slice).unwrap_or_default();
    if !rows.iter().any(timed) {
        return "Contained-run stage timings: none recorded yet\n".to_owned();
    }
    let number = |value: &Value| value.as_u64().map_or("n/a".to_owned(), |n| n.to_string());
    let mut text = "Contained-run stage timings, microseconds per run:\n".to_owned();
    for row in rows {
        text.push_str(&format!(
            "  {:<22} p50 {:>8}  p95 {:>8}  ({} runs)\n",
            row["stage"].as_str().unwrap_or(""),
            number(&row["p50Us"]),
            number(&row["p95Us"]),
            row["runs"],
        ));
    }
    text
}

/// `class count, …` for a breakdown object, largest first.
fn breakdown(value: &Value) -> String {
    let mut classes: Vec<(&String, u64)> = value
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(class, count)| Some((class, count.as_u64()?)))
        .collect();
    classes.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    classes
        .iter()
        .map(|(class, count)| format!("{class} {count}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The captured-denial lines of the text report, given the `denials` object.
pub(in crate::friction_metrics_cli) fn render_denials(denials: &Value) -> String {
    let mut text = String::new();
    for (label, key) in [("operation", "byOperation"), ("path", "byPath")] {
        let classes = breakdown(&denials[key]);
        if !classes.is_empty() {
            text.push_str(&format!("Captured denials by {label}: {classes}\n"));
        }
    }
    let clients = breakdown(&denials["boxInducedNetworkByClient"]);
    if !clients.is_empty() {
        text.push_str(&format!(
            "Network denials in box-induced failures, by client: {clients}\n"
        ));
    }
    text
}

#[cfg(test)]
#[path = "friction_metrics_stages_tests.rs"]
mod tests;
