//! One-shot terminal confirmation for the CLI's no-gate hook removal path.

use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use crate::guard_store_json::py_strip;
use crate::hook_removal_sweep::PlanRequest;

pub(crate) const COMMAND: &str = "hook-removal-presence";
pub(crate) const FEATURE: &str = "native-hook-removal-presence-v1";
pub(crate) const PLAN_FEATURE: &str = "native-hook-removal-presence-plan-v1";
pub(crate) const PLAN_FILE_FEATURE: &str = "native-hook-removal-presence-plan-file-v1";
const MAX_INLINE_PLAN_BYTES: usize = 8 * 1024;
const MAX_PLAN_FILE_BYTES: usize = 1024 * 1024;
const PLAN_TIMEOUT: Duration = Duration::from_secs(60);

const CONFIRMATION_PHRASE: &str = "remove guard hooks";
const NO_GATE_NOTICE: &str = "No local approval gate is configured, so Guard cannot ask for a password or authenticator code. Enable one in `hol-guard dashboard` under Settings > Approval gate to protect this action.";

// The Python CLI maps these exit statuses to its standard approval errors.
const CONFIRMED: i32 = 0;
const INTERACTIVE_REQUIRED: i32 = 3;
const DECLINED: i32 = 4;
const MISMATCH: i32 = 5;

pub(crate) fn run(affected: &str) -> i32 {
    let stdin = io::stdin();
    confirm(
        affected,
        stdin.is_terminal(),
        stdin.lock(),
        io::stdout().lock(),
        io::stderr().lock(),
    )
}

/// Scan before prompting on current launchers. The scan has the same time
/// limit as the one-shot plan it replaces. An unavailable scan names the
/// whole roster, since it cannot establish that any app is unaffected.
pub(crate) fn run_planned(payload: &str) -> i32 {
    if !io::stdin().is_terminal() {
        return INTERACTIVE_REQUIRED;
    }
    if payload.len() > MAX_INLINE_PLAN_BYTES {
        return DECLINED;
    }
    confirm_plan(payload.as_bytes())
}

pub(crate) fn run_plan_file(path: &str) -> i32 {
    if !io::stdin().is_terminal() {
        return INTERACTIVE_REQUIRED;
    }
    let Some(payload) = read_plan_file(Path::new(path)) else {
        return DECLINED;
    };
    confirm_plan(&payload)
}

fn read_plan_file(path: &Path) -> Option<Vec<u8>> {
    let (_, file) = crate::codex_hook_file_identity_op::open_regular(path)?;
    let mut payload = Vec::new();
    file.take((MAX_PLAN_FILE_BYTES + 1) as u64)
        .read_to_end(&mut payload)
        .ok()?;
    (payload.len() <= MAX_PLAN_FILE_BYTES).then_some(payload)
}

fn confirm_plan(payload: &[u8]) -> i32 {
    let Ok(plan) = serde_json::from_slice::<PlanRequest>(payload) else {
        return DECLINED;
    };
    run(&planned_affected(plan))
}

fn planned_affected(plan: PlanRequest) -> String {
    let roster = plan.harnesses.join(", ");
    let (sender, receiver) = mpsc::sync_channel(1);
    let scan = std::thread::Builder::new()
        .name("hook-removal-presence-plan".to_owned())
        .spawn(move || {
            let _ = sender.send(plan.affected_harnesses());
        });
    let affected = if scan.is_ok() {
        receiver
            .recv_timeout(PLAN_TIMEOUT)
            .ok()
            .and_then(Result::ok)
    } else {
        None
    }
    .unwrap_or(roster);
    if affected.is_empty() {
        "no apps".to_owned()
    } else {
        affected
    }
}

fn confirm(
    affected: &str,
    interactive: bool,
    mut input: impl BufRead,
    mut output: impl Write,
    mut diagnostics: impl Write,
) -> i32 {
    if !interactive {
        return INTERACTIVE_REQUIRED;
    }
    let prompted = writeln!(diagnostics, "{NO_GATE_NOTICE}")
        .and_then(|()| writeln!(diagnostics, "This will remove Guard hooks from: {affected}"))
        .and_then(|()| diagnostics.flush())
        .and_then(|()| write!(output, "Type \"{CONFIRMATION_PHRASE}\" to continue: "))
        .and_then(|()| output.flush());
    if prompted.is_err() {
        return DECLINED;
    }
    let mut line = String::new();
    match input.read_line(&mut line) {
        Ok(0) | Err(_) => DECLINED,
        Ok(_) if py_strip(&line).to_lowercase() == CONFIRMATION_PHRASE => CONFIRMED,
        Ok(_) => MISMATCH,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn the_native_presence_names_active_and_discovered_harnesses() {
        let home = tempfile::tempdir().unwrap();
        let settings = home.path().join(".claude/settings.json");
        fs::create_dir_all(settings.parent().unwrap()).unwrap();
        let original = serde_json::json!({
            "hooks": {"PreToolUse": [{"hooks": [{
                "type": "command",
                "command": "hol-guard hook --harness claude-code --event PreToolUse"
            }]}]}
        })
        .to_string();
        fs::write(&settings, &original).unwrap();
        let request = serde_json::json!({
            "home": home.path(),
            "workspace": null,
            "harnesses": ["cursor", "claude-code", "codex"],
            "active": ["cursor"],
        });
        let plan = serde_json::from_value(request).unwrap();
        assert_eq!(planned_affected(plan), "cursor, claude-code");
        assert_eq!(fs::read_to_string(settings).unwrap(), original);
    }

    #[test]
    fn the_native_presence_uses_the_roster_when_the_scan_is_unavailable() {
        let home = tempfile::tempdir().unwrap();
        for (path, label) in [
            (home.path(), "no apps"),
            (std::path::Path::new("relative"), "cursor, codex"),
        ] {
            let plan = serde_json::from_value(serde_json::json!({
                "home": path,
                "workspace": null,
                "harnesses": ["cursor", "codex"],
                "active": [],
            }))
            .unwrap();
            assert_eq!(planned_affected(plan), label);
        }
    }

    #[test]
    fn plan_file_can_carry_a_request_larger_than_the_inline_limit() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("plan.json");
        let mut request = serde_json::json!({
            "home": directory.path(),
            "workspace": null,
            "harnesses": ["codex"],
            "active": ["codex"],
        })
        .to_string()
        .into_bytes();
        request.resize(MAX_INLINE_PLAN_BYTES + 1, b' ');
        fs::write(&path, &request).unwrap();
        let payload = read_plan_file(&path).unwrap();
        let plan = serde_json::from_slice(&payload).unwrap();
        assert_eq!(planned_affected(plan), "codex");

        request.resize(MAX_PLAN_FILE_BYTES + 1, b' ');
        fs::write(&path, &request).unwrap();
        assert!(read_plan_file(&path).is_none());
        assert!(read_plan_file(directory.path()).is_none());
    }

    #[test]
    fn a_non_terminal_cannot_confirm_and_receives_no_prompt() {
        let mut output = Vec::new();
        let mut diagnostics = Vec::new();
        assert_eq!(
            confirm(
                "codex",
                false,
                b"remove guard hooks\n".as_slice(),
                &mut output,
                &mut diagnostics
            ),
            INTERACTIVE_REQUIRED
        );
        assert!(output.is_empty());
        assert!(diagnostics.is_empty());
    }

    #[test]
    fn a_terminal_confirms_only_the_normalized_phrase_and_treats_eof_as_declined() {
        for (input, expected) in [
            ("\u{1c} REMOVE GUARD HOOKS \r\n", CONFIRMED),
            ("remove guard hooks\ntrailing input", CONFIRMED),
            ("remove guard hooks now\n", MISMATCH),
            ("\n", MISMATCH),
            ("", DECLINED),
        ] {
            let mut output = Vec::new();
            let mut diagnostics = Vec::new();
            assert_eq!(
                confirm(
                    "codex",
                    true,
                    input.as_bytes(),
                    &mut output,
                    &mut diagnostics
                ),
                expected
            );
            assert_eq!(
                output.as_slice(),
                b"Type \"remove guard hooks\" to continue: "
            );
            assert_eq!(
                diagnostics.as_slice(),
                format!("{NO_GATE_NOTICE}\nThis will remove Guard hooks from: codex\n").as_bytes()
            );
        }
    }
}
