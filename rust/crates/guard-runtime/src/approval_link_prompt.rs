//! Hook and protect approval presentation. Never authorizes a launch.
use super::{non_empty, primary_url, Binding};
use crate::runner_authority_op::{KindResult, ERR_INVALID};
use serde_json::{json, Value};

pub(super) fn plan(args: &Value) -> KindResult {
    let flow = args["flow"].as_object().ok_or(ERR_INVALID)?;
    let browser = match flow.get("auto_open_browser") {
        None => true,
        Some(value) => value.as_bool().ok_or(ERR_INVALID)?,
    };
    let policy = if flow.get("tier").and_then(Value::as_str) != Some("approval-center") {
        "notify-only"
    } else if !browser {
        "never-auto-open"
    } else {
        args["policy"].as_str().ok_or(ERR_INVALID)?
    };
    Ok(json!({
        "policy": policy,
        "delivery": {
            "destination": if browser { "browser" } else { "harness" },
            "prompt_channel": non_empty(args["flow"]["prompt_channel"].as_str()).unwrap_or("browser"),
            "summary": args["flow"]["summary"].as_str().unwrap_or_default(),
        }
    }))
}

fn risk_summary(rows: &[Value]) -> String {
    let mut signals = rows
        .iter()
        .filter_map(Value::as_array)
        .flatten()
        .filter_map(Value::as_str);
    let Some(first) = signals.next() else {
        return "No obvious secret-access or network signal was detected.".into();
    };
    match signals.find(|signal| *signal != first) {
        Some(second) => format!("Risk signals: {first}, {second}."),
        None => format!("Risk signal: {first}."),
    }
}

pub(super) fn hint(args: &Value, queued: &[Value]) -> KindResult {
    let text = |key: &str| args[key].as_str();
    let harness = text("harness").ok_or(ERR_INVALID)?;
    let center = text("approval_center_url").ok_or(ERR_INVALID)?;
    let rows = args["signals"]
        .as_array()
        .filter(|rows| rows.len() == queued.len())
        .ok_or(ERR_INVALID)?;
    let binding = Binding {
        harness: Some(harness),
        request_id: non_empty(text("request_id")),
        artifact_id: non_empty(text("artifact_id")),
    };
    let url = non_empty(text("review_url"))
        .map(str::to_owned)
        .or_else(|| primary_url(queued, binding, Some(center)))
        .unwrap_or_else(|| center.to_owned());
    let count = queued.len();
    let plural = if count == 1 { "" } else { "s" };
    let summary = args["flow"]["summary"].as_str().unwrap_or_default();
    let fallback = args["flow"]["fallback_hint"].as_str().unwrap_or_default();
    let risk = risk_summary(rows);
    Ok(json!({"hint": format!(
        "Guard queued {count} approval request{plural} for {harness}. {summary} Review them in the Guard approval center at {url}. {risk} {fallback}"
    )}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delivery_and_open_policy_are_independent() {
        for (tier, browser, expected, destination) in [
            ("native-or-center", true, "notify-only", "browser"),
            ("native-or-center", false, "notify-only", "harness"),
            ("approval-center", false, "never-auto-open", "harness"),
            ("approval-center", true, "native-only", "browser"),
        ] {
            let result = super::super::dispatch(&json!({"mode":"prompt", "policy":"native-only",
                "flow":{"tier":tier, "auto_open_browser":browser, "prompt_channel":"hook", "summary":"Review"}})).unwrap();
            assert_eq!(result["policy"], expected);
            assert_eq!(
                result["delivery"],
                json!({"destination":destination, "prompt_channel":"hook", "summary":"Review"})
            );
        }
        assert!(plan(&json!({"flow":{"tier":"approval-center", "auto_open_browser":"false"}, "policy":"auto-open-once"})).is_err());
    }

    #[test]
    fn hint_uses_first_two_distinct_signals_in_queue_order() {
        let mut args = json!({"mode":"hint", "harness":"test", "approval_center_url":"http://localhost",
            "queued":[{"request_id":"a","harness":"test"},{}], "signals":[["network", "network"],[null,"files","extra"]],
            "flow":{"summary":"Check.", "fallback_hint":"Retry."}, "review_url":"selected"});
        let answer = super::super::dispatch(&args).unwrap();
        assert_eq!(answer["hint"], "Guard queued 2 approval requests for test. Check. Review them in the Guard approval center at selected. Risk signals: network, files. Retry.");
        args["signals"] = json!([]);
        assert!(super::super::dispatch(&args).is_err());
        assert_eq!(
            risk_summary(&[json!(["files", "files"])]),
            "Risk signal: files."
        );
        assert!(risk_summary(&[]).starts_with("No obvious"));
    }
}
