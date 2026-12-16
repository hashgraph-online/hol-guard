use guard_command::pretool::evaluate_pre_tool_envelope;
use serde_json::json;

fn prompt(text: &str) -> guard_contracts::PreToolResultV1 {
    evaluate_pre_tool_envelope(
        "generic",
        "UserPromptSubmit",
        &json!({"hook_event_name": "UserPromptSubmit", "prompt": text}),
    )
}

fn assert_allowed(text: &str) {
    let result = prompt(text);
    assert_eq!(result.minimum_action, "allow", "{text}");
    assert_eq!(result.reason_code, "native_prompt_benign", "{text}");
}

fn assert_not_benign(text: &str) {
    let result = prompt(text);
    assert_ne!(result.reason_code, "native_prompt_benign", "{text}");
}

/// Pull request text pasted as a prompt lists its checks as a pair, with the
/// formatter named once before both halves. The whole prompt was refused and
/// the session ended before the agent did any work.
#[test]
fn a_formatter_pair_in_a_check_list_stays_benign() {
    assert_allowed("Full suite 228 passed, ruff check/format and mypy clean.");
    assert_allowed("Run the linter: lint/format must pass before you push.");
    assert_allowed("CI runs black and format checks on every commit.");
    assert_allowed("Fix the failing test; ruff check, format and pytest are green.");
    assert_allowed("Rustfmt/format and clippy pass on the crate.");
    assert_allowed("Run the checks: lint/format and test before you push.");
    assert_allowed("Push the fix onto the feature branch, then check and format.");
    assert_allowed("Push the branch to main, then check and format.");
    assert_allowed("Push the branch to 'main', then check and format.");
    assert_allowed("Fix the code, ruff check/format and then pytest.");
    assert_allowed("Review the change: `ruff check/format` passed and the tests are green.");
}

/// The pair mask only answers the code sense. Storage, hardware, an object
/// after the verb, or no code word in the sentence keeps `format` in view.
#[test]
fn a_formatter_pair_never_hides_a_disk_format() {
    assert_not_benign("ruff check/format the T7 before you copy the build.");
    assert_not_benign("Lint and format it, the stick is plugged in.");
    assert_not_benign("ruff check/format and then wipe D:");
    assert_not_benign("Fix the code, ruff check/format and then the Samsung T7.");
    assert_not_benign("Copy the repo to \"Samsung T7\", then check and format.");
    assert_not_benign("Copy the repo to `Samsung T7`, then check and format.");
    assert_not_benign("lint/format /dev/sdb1");
    assert_not_benign("Run check/format.");
    assert_not_benign("ruff check/format passed. Now format the disk.");
    assert_not_benign("Fix the tests and lint/format, T7 next.");
    assert_not_benign("Fix the repo and ruff check/format\nSamsung T7");
    assert_not_benign("Fix the code and lint/format and the T7.");
    assert_not_benign("ruff check/format, T7 next.");
    assert_not_benign("Run tests, then check and format both Samsung T7s.");
    assert_not_benign("Run ruff check/format 'Samsung T7'");
    assert_not_benign("Run tests, then check and format and test the Samsung T7.");
    assert_not_benign("Copy the repo onto the Samsung T7, then check and format.");
    assert_not_benign("Copy the repo to the Samsung T7, then check and format.");
    assert_not_benign("Move the repo into the Samsung T7 and lint/format.");
}
