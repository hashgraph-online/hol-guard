//! A loop that counts matches per word and prints each count with its word,
//! such as
//! `for m in "events'" stage; do n=$(rg -l -F "$m" app/src | wc -l); echo "$n  $m"; done`,
//! reads and prints only. The word may hold an apostrophe, which the loop
//! hands its body as text. Anything that would let the word or the value
//! reach a program the text does not show keeps its review.
//!
//! The same loops after `cd app &&` are judged in the unit tests of the
//! projections and in the benign gate: this harness's controls contain any
//! `cd` chain, and the contained launch reads no `$( … )` it did not write.

use super::workspace_contained_tests::reason;

/// Verdicts that do not let the command run: the generic review, the
/// extension rule a pipe into a shell meets first, and the delete rule.
const HELD: [&str; 3] = [
    "native_command_review_required",
    "native_command_extension_evaluation_failed",
    "native_destructive_command",
];

fn sources(name: &str) -> std::path::PathBuf {
    let ws = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/loop-count-label")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&ws);
    std::fs::create_dir_all(ws.join(".git")).unwrap();
    std::fs::write(ws.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
    std::fs::write(ws.join("package.json"), "{}").unwrap();
    std::fs::create_dir_all(ws.join("app/src")).unwrap();
    let ws = ws.canonicalize().unwrap();
    std::fs::write(ws.join("app/src/stage.ts"), "export const events = 1;\n").unwrap();
    ws
}

#[test]
fn a_count_per_word_printed_with_its_word_is_allowed() {
    let ws = sources("loop-count-label-allow");
    let failed = [
        "for m in \"events'\" stage; do n=$(rg -l -F \"$m\" app/src | wc -l); echo \"$n  $m\"; done",
        "for m in \"events'\" \"it's\"; do n=$(rg -l -F \"$m\" app/src -g '*.ts' | wc -l | tr -d ' '); echo \"$n  $m\"; done",
        "for m in \"it's\" b; do rg -l -F \"$m\" app/src; done",
        // A bare reference reads the same one field.
        "for m in \"it's\" b; do rg -l -F $m app/src; done",
        "for m in \"it's\" events; do grep -n -F \"$m\" app/src/stage.ts | head -1; done",
    ]
    .into_iter()
    .map(|command| (command, reason("claude-code", command, &ws, true)))
    .filter(|(_, got)| HELD.contains(&got.as_str()))
    .collect::<Vec<_>>();
    let _ = std::fs::remove_dir_all(&ws);
    assert!(failed.is_empty(), "{failed:#?}");
}

#[test]
fn a_word_or_value_that_could_reach_a_program_keeps_its_review() {
    let ws = sources("loop-count-label-review");
    let failed = [
        // Nested in a substitution inside double quotes.
        "for m in \"it's\"; do echo \"$(rg -l -F $m app/src)\"; done",
        // The value read by a program.
        "for m in \"it's\"; do n=$(rg -l -F \"$m\" app/src); cat $n; done",
        "for m in \"it's\"; do n=$(rg -l -F \"$m\" app/src); echo $n | sh; done",
        // The same loop shape with a delete keeps the delete's verdict.
        "for m in \"it's\" notes; do rm -rf ~/$m; done",
    ]
    .into_iter()
    .map(|command| (command, reason("claude-code", command, &ws, true)))
    .filter(|(_, got)| !HELD.contains(&got.as_str()))
    .collect::<Vec<_>>();
    let _ = std::fs::remove_dir_all(&ws);
    assert!(failed.is_empty(), "{failed:#?}");
}
