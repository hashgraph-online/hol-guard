//! Unavailable and readiness display projections for the synthetic inspection oracle.

use super::{b, empty, list, obj, present, s, strings, trace, Canonical, PyVal, SCHEMA};

const RECOVERY: [&str; 2] = ["hol-guard daemon status", "hol-guard daemon repair"];
const REASONS: [&str; 6] = [
    "native_review_unavailable",
    "native_evaluation_failed",
    "daemon_not_running",
    "daemon_start_failed",
    "daemon_start_timeout",
    "daemon_request_failed",
];

fn quote(text: &str) -> String {
    if text.is_empty() {
        return "''".to_owned();
    }
    if text
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"_@%+=:,./-".contains(&b))
    {
        return text.to_owned();
    }
    format!("'{}'", text.replace('\'', "'\"'\"'"))
}
fn recovery_commands(home: Option<&str>) -> PyVal {
    list(
        RECOVERY
            .iter()
            .map(|cmd| {
                s(home.map_or((*cmd).to_owned(), |home| {
                    format!("{cmd} --guard-home {}", quote(home))
                }))
            })
            .collect(),
    )
}
pub(super) fn readiness(code: &str, failed: bool, home: Option<&str>) -> PyVal {
    let code = if REASONS.contains(&code) {
        code
    } else {
        "native_review_unavailable"
    };
    obj([
        (
            "state",
            s(if failed || code == "native_evaluation_failed" {
                "failed"
            } else {
                "unavailable"
            }),
        ),
        ("reason_code", s(code)),
        ("verdict", s("not_evaluated")),
        ("safe_verdict", b(false)),
        ("recovery_commands", recovery_commands(home)),
    ])
}
pub(super) fn unavailable(
    command: &str,
    canonical: Option<&Canonical>,
    failed: bool,
    code: Option<&str>,
) -> PyVal {
    let reason = if failed {
        "Native command evaluation failed. The command remains blocked."
    } else {
        "Native inspection is unavailable. Check native runtime and command-control status."
    };
    let recovery = if failed {
        "Re-run the Guard scan or repair the native runtime; the command stays blocked until evaluation succeeds."
    } else {
        "Verify the native runtime is installed and command control is healthy, then retry."
    };
    let classification = obj([
        ("matched", b(false)),
        ("explicitly_benign", b(false)),
        ("action_class", PyVal::Null),
        ("reason", s(reason)),
        ("recovery", s(recovery)),
        (
            "normalized_command",
            s(canonical.map_or(command, |c| c.normalized.as_str())),
        ),
        (
            "wrapper_chain",
            canonical.map_or_else(empty, |c| strings(&c.wrappers)),
        ),
    ]);
    obj([
        ("schema_version", PyVal::Int(SCHEMA.to_owned())),
        ("status", s("native_unavailable")),
        ("command", s(command)),
        ("classification", classification),
        ("risk_classes", empty()),
        ("minimum_action", s(if failed { "block" } else { "review" })),
        ("controlling_rule_id", PyVal::Null),
        ("signals", empty()),
        ("extensions", empty()),
        ("rules", empty()),
        (
            "command_model",
            canonical.map_or(PyVal::Null, |c| c.model.clone()),
        ),
        (
            "trace",
            list(vec![trace(
                "native-command-evidence",
                if failed { "failed" } else { "unavailable" },
                if failed {
                    "Native command evaluation failed; the bound native model and terminal block are preserved."
                } else {
                    "No Python matcher fallback or target execution was performed."
                },
            )]),
        ),
        ("policy_evaluation", s("not_run")),
        ("side_effects", s("none")),
        (
            "readiness",
            readiness(
                if failed {
                    "native_evaluation_failed"
                } else {
                    present(code).unwrap_or("native_review_unavailable")
                },
                failed,
                None,
            ),
        ),
    ])
}
