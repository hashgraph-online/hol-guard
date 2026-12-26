//! Shared launch verdicts for the native hook bridge and legacy callers.

use std::path::Path;

use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::runner_authority_op::{KindResult, ERR_INVALID};

const DEFAULT_KIND: &str = "transport-failure";
const FAILURE_KINDS: [&str; 3] = [
    "authenticated-control-plane-failure",
    "overload",
    "transport-failure",
];

/// `launch_failure_kind`: `failure_kind` as the child is told it, which is
/// `transport-failure` unless it is one of the three the bridge knows.
pub(crate) fn failure_kind(args: &Map<String, Value>) -> KindResult {
    let kind = args.get("failure_kind").and_then(Value::as_str);
    Ok(json!({ "failure_kind": normalized_kind(kind) }))
}

pub(crate) fn normalized_kind(kind: Option<&str>) -> &str {
    kind.filter(|kind| FAILURE_KINDS.contains(kind))
        .unwrap_or(DEFAULT_KIND)
}

/// Read the same strict path pair at manifest verification and worker handoff.
/// Decode directly from the private argument so duplicate keys cannot collapse.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecoveryPaths {
    pub(crate) guard_home: String,
    pub(crate) home_dir: String,
}

pub(crate) fn recovery_paths(raw: &str) -> Option<RecoveryPaths> {
    if !raw.trim_start().starts_with('{') {
        return None;
    }
    let paths: RecoveryPaths = serde_json::from_str(raw).ok()?;
    [&paths.guard_home, &paths.home_dir]
        .iter()
        .all(|path| Path::new(path).is_absolute() && !path.contains('\0'))
        .then_some(paths)
}

pub(crate) fn frozen_recovery(raw: &str, kind: Option<&str>) -> Value {
    let Some(paths) = recovery_paths(raw) else {
        return json!({"error": "Invalid frozen daemon recovery payload"});
    };
    json!({
        "guard_home": paths.guard_home,
        "home_dir": paths.home_dir,
        "failure_kind": normalized_kind(kind),
    })
}

pub(crate) fn clean_exit(
    exited_zero: bool,
    output_limit_exceeded: bool,
    timed_out: bool,
    containment_failed: bool,
) -> bool {
    exited_zero && !output_limit_exceeded && !timed_out && !containment_failed
}

/// `launch_result`: the child succeeded only when it exited zero without
/// exceeding its output limit, timing out or failing containment.
pub(crate) fn succeeded(args: &Map<String, Value>) -> KindResult {
    let flag = |key: &str| match args.get(key) {
        Some(Value::Bool(value)) => Ok(*value),
        _ => Err(ERR_INVALID),
    };
    let exited_zero = args.get("returncode").and_then(Value::as_i64) == Some(0);
    // Legacy callers can stop reporting once a failure is conclusive.
    // A success still requires all three explicit false flags.
    let exceeded = flag("output_limit_exceeded")?;
    let timed_out = !exceeded && flag("timed_out")?;
    let uncontained = !exceeded && !timed_out && flag("containment_failed")?;
    let success = clean_exit(exited_zero, exceeded, timed_out, uncontained);
    Ok(json!({ "succeeded": success }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(value: Value) -> Map<String, Value> {
        value.as_object().cloned().expect("an object")
    }

    #[test]
    fn an_unknown_failure_kind_becomes_a_transport_failure() {
        for kind in FAILURE_KINDS {
            let answer = failure_kind(&map(json!({ "failure_kind": kind }))).unwrap();
            assert_eq!(answer["failure_kind"], json!(kind));
        }
        for given in [json!("other"), json!(7), Value::Null] {
            let answer = failure_kind(&map(json!({ "failure_kind": given }))).unwrap();
            assert_eq!(answer["failure_kind"], json!("transport-failure"));
        }
        let missing = failure_kind(&Map::new()).unwrap();
        assert_eq!(missing["failure_kind"], json!("transport-failure"));
    }

    #[test]
    fn partial_reports_can_confirm_failure_but_never_success() {
        let mut report = map(json!({"returncode": 0}));
        for name in ["output_limit_exceeded", "timed_out", "containment_failed"] {
            assert!(succeeded(&report).is_err());
            report.insert(name.into(), json!(true));
            assert_eq!(succeeded(&report).unwrap(), json!({"succeeded": false}));
            report.insert(name.into(), json!(false));
        }
        assert_eq!(succeeded(&report).unwrap(), json!({"succeeded": true}));
    }

    #[test]
    fn only_a_clean_zero_exit_succeeds() {
        let result = |code: Value, limit: bool, timed_out: bool, contained: bool| {
            succeeded(&map(json!({
                "returncode": code,
                "output_limit_exceeded": limit,
                "timed_out": timed_out,
                "containment_failed": contained,
            })))
            .unwrap()["succeeded"]
                .clone()
        };
        assert_eq!(result(json!(0), false, false, false), json!(true));
        for answer in [
            result(json!(1), false, false, false),
            result(Value::Null, false, false, false),
            result(json!(0), true, false, false),
            result(json!(0), false, true, false),
            result(json!(0), false, false, true),
        ] {
            assert_eq!(answer, json!(false));
        }
        assert!(succeeded(&map(json!({ "returncode": 0 }))).is_err());
    }
}
