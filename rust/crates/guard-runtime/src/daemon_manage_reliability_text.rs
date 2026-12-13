//! Terminal view of the existing read-only reliability report.

use std::fmt::Write as _;

use serde_json::{json, Map, Value};

const SCHEMA: &str = "daemon-reliability-text-v1";
const RAW_LIMIT: usize = 64 * 1024;
const TEXT_LIMIT: usize = 2 * RAW_LIMIT + 4 * 1024;
const NS_PER_SECOND: u64 = 1_000_000_000;
const SECONDS_PER_DAY: u64 = 86_400;
const NS_PER_DAY: u64 = SECONDS_PER_DAY * NS_PER_SECOND;

pub(super) fn format_if_requested(args: &Map<String, Value>, raw: Value) -> Value {
    if args.get("format").and_then(Value::as_str) == Some("text") {
        answer(&raw)
    } else {
        raw
    }
}

fn answer(raw: &Value) -> Value {
    // The legacy caller accepts at most 64 KiB including daemon-manage's
    // newline. Do not let the text-only lane make a previously oversized
    // report usable. A null answer keeps the old transport-failure message.
    if serde_json::to_vec(raw).map_or(true, |encoded| encoded.len() >= RAW_LIMIT) {
        return Value::Null;
    }
    let answer = json!({"schema": SCHEMA, "text": render(raw)});
    // Each dynamic label, count or PID in the terminal body is already in
    // the raw report. Strings keep their JSON escaping. Per-row whitespace
    // and the escaped newline add at most a second copy of each row's raw
    // field delimiter budget; fixed headings and notes fit in 4 KiB.
    if serde_json::to_vec(&answer).map_or(true, |encoded| encoded.len() >= TEXT_LIMIT) {
        return Value::Null;
    }
    answer
}

fn count(value: &Value) -> u64 {
    value.as_u64().unwrap_or(0)
}

fn counts(value: &Value) -> impl Iterator<Item = (&str, u64)> {
    value
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(name, count)| Some((name.as_str(), count.as_u64()?)))
}

fn captions(value: &Value) -> String {
    counts(value)
        .map(|(name, count)| format!("{name} {count}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn block(out: &mut String, title: &str, report: &Value, groups: &str, note: &str) {
    let _ = writeln!(out, "{title}: {}{note}", count(&report["total"]));
    for (name, count) in counts(&report[groups]) {
        let _ = writeln!(out, "  {name}  {count}");
    }
}

fn day(value: &Value) -> String {
    let Some(ns) = value.as_u64().filter(|ns| *ns != 0) else {
        return "none".to_owned();
    };
    let days = ns / NS_PER_DAY;
    let next = (days + 1) * SECONDS_PER_DAY;
    // Python passes the rounded binary64 seconds to datetime, which rounds
    // to a microsecond. Just before midnight some nanoseconds therefore
    // print as the next day. In units of the binary64 step below midnight,
    // count the floats less than half a microsecond back, then include
    // half of the last step for the first (binary64) rounding.
    let step_den = 1_u64 << (52 - (next - 1).ilog2());
    let steps = step_den / 2_000_000;
    let rounding_ns = ((2 * steps + 1) * NS_PER_SECOND) / (2 * step_den);
    let days = days + u64::from(NS_PER_DAY - ns % NS_PER_DAY <= rounding_ns);
    let (year, month, day) = crate::guard_store_json::civil_date(days as i64);
    format!("{year:04}-{month:02}-{day:02}")
}

fn render(report: &Value) -> String {
    let days = report["window"]["days"].as_u64().unwrap_or(30);
    let mut out = format!("Guard daemon reliability, last {days} days\n\n");
    block(
        &mut out,
        "Daemon exits",
        &report["daemon_exits"],
        "by_cause",
        "",
    );

    let starts = &report["ready_per_day"];
    let total: u64 = counts(starts).map(|(_, count)| count).sum();
    let _ = writeln!(out, "Daemon starts: {total}");
    for (day, count) in counts(starts) {
        let _ = writeln!(out, "  {day}  {count}");
    }

    let launches = &report["failed_launches"];
    let note = match launches["status"].as_str() {
        Some("no_failures_recorded") => " (no failures recorded)",
        Some("log_unreadable") => " (a failure log could not be read safely; counts are partial)",
        _ => "",
    };
    block(&mut out, "Failed launches", launches, "by_code", note);

    let crashes = &report["crash_reports"];
    match crashes["status"].as_str().unwrap_or("not_checked") {
        status @ ("ok" | "scan_limit" | "incomplete") => {
            let _ = write!(out, "Crash reports: {}", count(&crashes["total"]));
            if status != "ok" {
                let _ = write!(out, " ({status}, partial)");
            }
            out.push('\n');
            for (label, key) in [("by origin", "by_origin"), ("by stack", "by_stack")] {
                let line = captions(&crashes[key]);
                if !line.is_empty() {
                    let _ = writeln!(out, "  {label}: {line}");
                }
            }
        }
        status => {
            let _ = writeln!(out, "Crash reports: {status}");
        }
    }

    let _ = writeln!(out, "Repairs run: {}", count(&report["repairs"]["total"]));
    block(
        &mut out,
        "Recovery requests",
        &report["recovery_requests"],
        "by_reason",
        "",
    );

    let orphaned = &report["orphaned_daemons"];
    let status = orphaned["status"].as_str().unwrap_or("unknown");
    let pids = if status == "known" {
        orphaned["pids"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_i64)
            .map(|pid| pid.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    } else {
        status.to_owned()
    };
    let displayed = if pids.is_empty() { "none" } else { &pids };
    let _ = writeln!(out, "Daemons besides the published one: {displayed}");

    let journal = &report["journal"];
    let status = journal["status"].as_str().unwrap_or("journal_unavailable");
    let _ = writeln!(
        out,
        "\nJournal: {status}; lifecycle records from {}, recovery records from {}",
        day(&journal["lifecycle_oldest_ns"]),
        day(&journal["recovery_oldest_ns"])
    );
    out
}

#[cfg(test)]
#[path = "daemon_manage_reliability_text_tests.rs"]
mod tests;
