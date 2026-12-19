//! Render typed adapter faults in the hook removal CLI report.

use serde_json::{json, Value};

const MAX_ERROR_CHARS: usize = 160;

fn transition_message(reason: &str, detail: Option<&str>) -> String {
    let message = format!("Runtime transition requires recovery: {reason}");
    match detail.filter(|detail| !detail.is_empty()) {
        Some(detail) => format!("{message} ({detail})"),
        None => message,
    }
}

fn invalid_failure() -> (&'static str, String) {
    (
        "TransitionError",
        transition_message("native_transition_invalid", None),
    )
}

fn os_error_name(errno: i64) -> &'static str {
    match i32::try_from(errno).ok() {
        Some(libc::EAGAIN | libc::EALREADY | libc::EINPROGRESS) => "BlockingIOError",
        Some(libc::EPIPE) => "BrokenPipeError",
        #[cfg(unix)]
        Some(libc::ESHUTDOWN) => "BrokenPipeError",
        Some(libc::ECHILD) => "ChildProcessError",
        Some(libc::ECONNABORTED) => "ConnectionAbortedError",
        Some(libc::ECONNREFUSED) => "ConnectionRefusedError",
        Some(libc::ECONNRESET) => "ConnectionResetError",
        Some(libc::EEXIST) => "FileExistsError",
        Some(libc::ENOENT) => "FileNotFoundError",
        Some(libc::EINTR) => "InterruptedError",
        Some(libc::EISDIR) => "IsADirectoryError",
        Some(libc::ENOTDIR) => "NotADirectoryError",
        Some(libc::EACCES | libc::EPERM) => "PermissionError",
        Some(libc::ESRCH) => "ProcessLookupError",
        Some(libc::ETIMEDOUT) => "TimeoutError",
        _ => "OSError",
    }
}

fn fault_description(fault: &Value) -> (&'static str, String) {
    if let Some(message) = fault["runtime"].as_str() {
        return ("RuntimeError", message.to_owned());
    }
    if fault["rollback"].is_object() {
        let (kind, message) = fault_description(&fault["rollback"]["rollback"]);
        return (
            "RuntimeError",
            format!("Codex hook transaction failed and rollback could not be completed: {kind}: {message}"),
        );
    }
    if let Some(adapter) = fault["adapter"].as_object() {
        let Some((kind, message)) = adapter.iter().next().filter(|_| adapter.len() == 1) else {
            return invalid_failure();
        };
        let Some(message) = message.as_str() else {
            return invalid_failure();
        };
        let kind = match kind.as_str() {
            "refusal" => "ValueError",
            "os_error" => "OSError",
            "not_found" => "FileNotFoundError",
            "runtime_error" => "RuntimeError",
            "integrity" => return (
                "CodexHookIntegrityError",
                "Codex publication needs recovery; Guard preserved the recovery record and current files.".to_owned(),
            ),
            _ => return invalid_failure(),
        };
        return (kind, message.to_owned());
    }
    if let Some(reason) = fault["transition"].as_str() {
        return (
            "TransitionError",
            transition_message(reason, fault["detail"].as_str()),
        );
    }
    if let (Some(_), Some(message)) = (fault["integrity"].as_str(), fault["message"].as_str()) {
        return ("CodexHookIntegrityError", message.to_owned());
    }
    if let Some(message) = fault["os"].as_str() {
        return match fault["errno"].as_i64() {
            Some(errno) => (os_error_name(errno), format!("[Errno {errno}] {message}")),
            None => ("OSError", message.to_owned()),
        };
    }
    invalid_failure()
}

pub(super) fn display_report(mut report: Value) -> Value {
    if let Some(rows) = report["harnesses"].as_array_mut() {
        for row in rows.iter_mut().filter_map(Value::as_object_mut) {
            let Some(failure) = row.remove("adapter_failure") else {
                continue;
            };
            let (kind, message) = match (
                failure["kind"].as_str(),
                failure["message"].as_str(),
                failure["reason"].as_str(),
            ) {
                (Some("timeout"), Some(message), _) => ("TimeoutError", message.to_owned()),
                (Some("runtime"), Some(message), _) => ("RuntimeError", message.to_owned()),
                (Some("integrity"), Some(message), _) if failure["code"].is_string() => {
                    ("CodexHookIntegrityError", message.to_owned())
                }
                (Some("transition"), _, Some(reason)) => {
                    ("TransitionError", transition_message(reason, None))
                }
                (Some("fault"), ..) => fault_description(&failure["fault"]),
                _ => invalid_failure(),
            };
            let message: String = message.chars().take(MAX_ERROR_CHARS).collect();
            row.insert(
                "adapter_error".into(),
                json!(format!("{kind}: {message}").trim()),
            );
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removal_report_renders_structured_adapter_failures() {
        let message = "é".repeat(161);
        let report = display_report(json!({"harnesses": [
            {"harness": "cursor", "adapter_failure": {"kind": "runtime", "message": message}},
            {"harness": "codex", "adapter_failure": {"kind": "fault", "fault": {
                "os": "file disappeared", "errno": libc::ENOENT,
            }}},
            {"harness": "claude-code", "adapter_error": "existing error"},
        ]}));
        assert_eq!(
            report["harnesses"][0]["adapter_error"],
            format!("RuntimeError: {}", "é".repeat(160))
        );
        assert!(report["harnesses"][0].get("adapter_failure").is_none());
        assert_eq!(
            report["harnesses"][1]["adapter_error"],
            format!(
                "FileNotFoundError: [Errno {}] file disappeared",
                libc::ENOENT
            )
        );
        assert_eq!(report["harnesses"][2]["adapter_error"], "existing error");
    }
}
