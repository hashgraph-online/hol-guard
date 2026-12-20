//! Broker request timing in the `hol-guard metrics` report (GSR-T059).
//!
//! The network and package broker records, on each connection's audit record,
//! how many microseconds it spent on the request itself (`setup_us`: from
//! holding the request head to being ready to reach the destination). This
//! reads those durations from the broker's audit log and reports the
//! nearest-rank p50 and p95, overall and per route, against the parent plan's
//! 5 ms p95 target. Counts and durations only: of each record this reads the
//! time, the route class and the duration, never a host, a session or a
//! payload. A row that is not a JSON object, has no duration, or names a route
//! this build does not know is dropped.

use std::path::Path;

use chrono::DateTime;
use guard_egress_broker::audit_chain;
use guard_egress_broker::audit_log::MAX_AUDIT_BYTES;
use serde_json::{json, Value};

use super::query::percentile;

/// The parent plan's p95 target for the broker's own time per request.
pub(in crate::friction_metrics_cli) const TARGET_P95_US: u64 = 5_000;

/// Route classes the broker records, in the order the report lists them.
const ROUTES: [&str; 8] = [
    "tunnel",
    "credential",
    "screened",
    "web-read",
    "outbox",
    "registry",
    "self-check",
    "deny",
];

/// One route class (or all of them) over the timed requests in the window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::friction_metrics_cli) struct Summary {
    pub(in crate::friction_metrics_cli) requests: u64,
    pub(in crate::friction_metrics_cli) p50_us: Option<u64>,
    pub(in crate::friction_metrics_cli) p95_us: Option<u64>,
}

fn summarize(mut micros: Vec<u64>) -> Summary {
    micros.sort_unstable();
    Summary {
        requests: u64::try_from(micros.len()).unwrap_or(u64::MAX),
        p50_us: percentile(&micros, 50),
        p95_us: percentile(&micros, 95),
    }
}

/// The timed requests in `[since_us, until_us)`, as one duration list per
/// route in [`ROUTES`] order, read from the broker's two audit logs through
/// the broker's own bounded reader: a log that is missing, linked, not a
/// regular file, shared or over `cap` bytes reads as no records, and a read
/// that straddles a rotation is repeated so no batch is missed.
pub(in crate::friction_metrics_cli) fn durations(
    guard_home: &Path,
    since_us: u64,
    until_us: u64,
    cap: u64,
) -> Vec<Vec<u64>> {
    let mut by_route: Vec<Vec<u64>> = vec![Vec::new(); ROUTES.len()];
    for row in audit_chain::records_across_rotation(guard_home, cap) {
        let (Some(at), Some(micros)) = (
            row.get("at_ms").and_then(Value::as_u64),
            row.get("setup_us").and_then(Value::as_u64),
        ) else {
            continue;
        };
        let Some(index) = row
            .get("route")
            .and_then(Value::as_str)
            .and_then(|route| ROUTES.iter().position(|known| *known == route))
        else {
            continue;
        };
        // The log keeps whole milliseconds; the window keeps microseconds.
        let at_us = at.saturating_mul(1_000);
        if at_us >= since_us && at_us < until_us {
            by_route[index].push(micros);
        }
    }
    by_route
}

/// The window's bounds in microseconds, from the report's RFC 3339 strings,
/// so a bound with a fraction of a millisecond is not rounded off.
fn bounds(since: &str, until: &str) -> Option<(u64, u64)> {
    let micros = |text: &str| {
        DateTime::parse_from_rfc3339(text)
            .ok()
            .and_then(|time| u64::try_from(time.timestamp_micros()).ok())
    };
    Some((micros(since)?, micros(until)?))
}

/// The report's `brokerRequests` object. Without a Guard home, or when the
/// broker has logged nothing in the window, no request is counted.
pub(in crate::friction_metrics_cli) fn to_json(
    guard_home: Option<&Path>,
    since: &str,
    until: &str,
) -> Value {
    let by_route = match (guard_home, bounds(since, until)) {
        (Some(home), Some((since_us, until_us))) => {
            durations(home, since_us, until_us, MAX_AUDIT_BYTES)
        }
        _ => vec![Vec::new(); ROUTES.len()],
    };
    report(by_route)
}

fn report(by_route: Vec<Vec<u64>>) -> Value {
    let all = summarize(by_route.iter().flatten().copied().collect());
    let routes: Vec<Value> = ROUTES
        .iter()
        .zip(by_route)
        .filter(|(_, micros)| !micros.is_empty())
        .map(|(route, micros)| {
            let summary = summarize(micros);
            json!({
                "route": route,
                "requests": summary.requests,
                "p50Us": summary.p50_us,
                "p95Us": summary.p95_us,
            })
        })
        .collect();
    json!({
        "timedRequests": all.requests,
        "p50Us": all.p50_us,
        "p95Us": all.p95_us,
        "targetP95Us": TARGET_P95_US,
        "p95WithinTarget": all.p95_us.map(|p95| p95 <= TARGET_P95_US),
        "byRoute": routes,
    })
}

/// The report's broker rows as text, or one line saying none were recorded.
pub(in crate::friction_metrics_cli) fn render(rows: &Value) -> String {
    if rows["timedRequests"].as_u64().unwrap_or(0) == 0 {
        return "Broker time per request: none recorded yet\n".to_owned();
    }
    let number = |value: &Value| value.as_u64().map_or("n/a".to_owned(), |n| n.to_string());
    let verdict = match rows["p95WithinTarget"].as_bool() {
        Some(true) => "within",
        Some(false) => "over",
        None => "n/a",
    };
    let mut text = format!(
        "Broker time per request, microseconds: p50 {}, p95 {} ({} requests), {verdict} the {} p95 target\n",
        number(&rows["p50Us"]),
        number(&rows["p95Us"]),
        rows["timedRequests"],
        rows["targetP95Us"],
    );
    for row in rows["byRoute"].as_array().into_iter().flatten() {
        text.push_str(&format!(
            "  {:<12} p50 {:>8}  p95 {:>8}  ({} requests)\n",
            row["route"].as_str().unwrap_or(""),
            number(&row["p50Us"]),
            number(&row["p95Us"]),
            row["requests"],
        ));
    }
    text
}

#[cfg(test)]
#[path = "friction_metrics_broker_tests.rs"]
mod tests;
