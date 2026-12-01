//! `$'…'` is single-quoted text with its escapes written out, so `$'rm'` and
//! `$'\x72m'` both run `rm`. The destructive floor read only the command as
//! written, where neither is the word `rm`, so a spelled-out removal of a home
//! got an approvable review while the plain one was blocked outright. Both
//! spellings now get the same reason on every platform.
use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use serde_json::json;

fn classify(command: &str) -> guard_contracts::PreToolResultV1 {
    evaluate_pre_tool_envelope_with_context(
        "codex",
        "PreToolUse",
        &json!({"tool_name":"Bash","tool_input":{"command":command}}),
        None,
        None,
        Some("/home/tester"),
        Some("/home/tester/project"),
    )
}

#[test]
fn a_spelled_out_removal_gets_the_plain_spellings_reason() {
    for (spelled, plain) in [
        ("$'rm' -rf /", "rm -rf /"),
        ("$'rm' -rf ~/notes", "rm -rf ~/notes"),
        ("$'\\x72m' -rf ~/notes", "rm -rf ~/notes"),
        ("$'\\162m' -rf ~/notes", "rm -rf ~/notes"),
        ("sh -c $'rm -rf ~/notes'", "sh -c 'rm -rf ~/notes'"),
        ("bash -c $'\\x72m -rf /'", "bash -c 'rm -rf /'"),
        ("$'shred' -u notes.txt", "shred -u notes.txt"),
        ("$'r'\\m -rf /", "rm -rf /"),
        (
            "echo \"$( $'rm' -rf ~/notes)\"",
            "echo \"$( rm -rf ~/notes)\"",
        ),
        ("echo \"`$'rm' -rf ~/notes`\"", "echo \"`rm -rf ~/notes`\""),
        (
            "bash -c \"$'rm' -rf ~/notes\"",
            "bash -c \"rm -rf ~/notes\"",
        ),
        ("echo $'\\q\\'' ; $'rm' -rf /", "echo $'\\q\\'' ; rm -rf /"),
    ] {
        let plain_result = classify(plain);
        assert_eq!(
            plain_result.reason_code, "native_destructive_command",
            "{plain}"
        );
        let spelled_result = classify(spelled);
        assert_eq!(
            (
                spelled_result.decision.as_str(),
                spelled_result.reason_code.as_str()
            ),
            (
                plain_result.decision.as_str(),
                plain_result.reason_code.as_str()
            ),
            "{spelled}: {}",
            spelled_result.reason
        );
    }
}

/// Text that only mentions a removal is no removal. Reading `$'…'` words
/// must not turn quoted search text, a printed word, a comment or a decoded
/// quote into a new block.
#[test]
fn quoted_text_that_names_a_removal_is_not_the_floor() {
    for command in [
        "grep -n 'rm -rf' docs/notes.md",
        "grep -n $'rm -rf' docs/notes.md",
        "grep -rn $'\\x72m -rf' docs",
        "echo \"$'rm' is a word\"",
        "echo $'rm' is a word",
        "echo ok # $'rm' -rf ~/notes",
        "echo $'x\\x27rm' -rf ~/notes",
        "printf '%s\\n' $'rm -rf build'",
        "$'rm' -rf build",
        "$'rm' -rf ~/project/build",
    ] {
        let result = classify(command);
        assert_ne!(
            result.reason_code, "native_destructive_command",
            "{command}: {}",
            result.reason
        );
    }
}

/// Reading the word adds nothing the plain spelling would not get: a search
/// or a printed word decides the same way spelled out or written plainly.
#[test]
fn a_spelled_out_argument_decides_as_its_plain_spelling() {
    for (spelled, plain) in [
        (
            "grep -n $'rm -rf' docs/notes.md",
            "grep -n 'rm -rf' docs/notes.md",
        ),
        ("grep -rn $'\\x72m -rf' docs", "grep -rn 'rm -rf' docs"),
        ("echo $'rm' is a word", "echo rm is a word"),
        (
            "printf '%s\\n' $'rm -rf build'",
            "printf '%s\\n' 'rm -rf build'",
        ),
        ("$'rm' -rf build", "rm -rf build"),
        ("echo \"$'rm' -rf ~/notes\"", "echo \"rm -rf ~/notes\""),
        ("echo $'x\\x27rm' -rf ~/notes", "echo \"x'rm\" -rf ~/notes"),
    ] {
        let spelled_result = classify(spelled);
        let plain_result = classify(plain);
        assert_eq!(
            (
                spelled_result.decision.as_str(),
                spelled_result.reason_code.as_str()
            ),
            (
                plain_result.decision.as_str(),
                plain_result.reason_code.as_str()
            ),
            "{spelled}: {}",
            spelled_result.reason
        );
    }
}
