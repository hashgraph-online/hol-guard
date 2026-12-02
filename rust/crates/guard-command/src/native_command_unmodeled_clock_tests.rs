//! Arithmetic over the clock's seconds reaches review.
use super::tests::{controls, decision, github};

const FAILED: &str = "native_command_extension_evaluation_failed";

/// `$(( $(date +%s) - start ))` times a step. `date` prints the seconds as
/// digits and nothing else, so the arithmetic around it evaluates a number
/// the way `$((count + 1))` does. Each of these blocked with no approval to
/// give, while the same timing kept in a variable first reached review.
#[test]
fn arithmetic_over_the_clock_reaches_review() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "s=$(date +%s); sleep 1; echo \"secs=$(( $(date +%s)-s ))\"",
        "echo $(( $(date +%s) + 60 ))",
        "start=$(date +%s); npm test; echo \"took $(( $(date +%s) - start ))s\"",
        "deadline=$(( $(date +%s) + 600 )); echo $deadline",
        "sleep $(( 60 - $(date +%s) % 60 ))",
        "echo $(( $(date -u +%s) / 3600 ))",
        "echo $(( ($(date +%s%N) - 5) / 1000000 ))",
    ] {
        let (action, code) = decision(&controls, command);
        assert_ne!(code, FAILED, "{command}");
        assert_eq!(action, "review", "{command}: {code}");
    }
}

/// Arithmetic evaluates the text a substitution prints, and a subscript in
/// that text runs whatever command it names. Only a clock reading with a
/// format of digit directives is read as a number; any other program, a
/// format that can print text, or a second command inside the substitution
/// keeps the evaluation failure.
#[test]
fn arithmetic_over_other_output_keeps_the_failure() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "echo $(( $(cat count.txt) + 1 ))",
        "echo $(( $(date) ))",
        "echo $(( $(date +'a[$(id)]') ))",
        "echo $(( $(date +x%s) ))",
        "echo $(( $(date +%s; rm -rf ~/notes) ))",
        "echo $(( $(date +%s) + $(rm -rf ~/notes) ))",
        "echo $(( $(date +%s -f ~/notes/when) ))",
        "echo $(( $(TZ=x date +%s) ))",
        "echo $(( $(date +%s) + $(date +'a[$(id)]') ))",
        "echo \"at=$(( $(date +%s) + $(rm -rf ~/notes) ))\"",
        "X=$(( $(date +%s) )) gh pr merge 17",
    ] {
        let (action, code) = decision(&controls, command);
        assert!(
            code == FAILED || action == "block" || action == "deny",
            "{command}: {action} {code}"
        );
    }
}
