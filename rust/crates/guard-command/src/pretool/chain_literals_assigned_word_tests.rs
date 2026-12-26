use super::super::command_begins;
use super::plain;
use crate::shell_structure::extract_command_substitution_spans;

/// Whether the last `job` in `command` is only an option's own name.
fn names_an_option(command: &str) -> bool {
    let chars: Vec<char> = command.chars().collect();
    let spans = extract_command_substitution_spans(command);
    let at = command[..command.rfind("job").unwrap()].chars().count();
    plain(&chars, &spans, command_begins(&chars, &spans)[at], at)
}

#[test]
fn a_bracket_in_a_finished_substitution_is_no_subscript_around_an_option() {
    for command in [
        "job=$(gh run view 12 --json url); gh run view --job",
        "job=$(gh run view 12 --jq '.jobs[0].id'); gh run view --job",
        "job=$(gh run view 12 --jq '.jobs[] | select(.name==\"a\")' | head -1); gh run view --job",
        "a=$(jq '.a[0]' a.json); job=$(jq '.b[0]' a.json); gh run view --job",
        "job=$(echo $((1 + 2))); gh run view --job",
    ] {
        assert!(names_an_option(command), "{command}");
    }
    for command in [
        "job=$(git rev-list --count HEAD); gh run view $(( --job",
        "job=$(git rev-list --count HEAD); echo $(( $(echo 2) --job",
        "job=$(git rev-list --count HEAD); a[$(echo 2) --job",
        "job=$(git rev-list --count HEAD); echo $[ $(echo 2) --job",
        "job=$(git rev-list --count HEAD); echo ${a: $(echo 2) --job",
        "job=$(git rev-list --count HEAD); echo $(echo $(( 1 - $(echo 2) --job )))",
    ] {
        assert!(!names_an_option(command), "{command}");
    }
}

#[test]
fn only_an_unquoted_parenthesis_is_the_shells_own() {
    for word in [
        "'(.a)'",
        "\"(.a)\"",
        "a\\(b",
        "'.a | \"(\"'",
        "x'('",
        "plain",
    ] {
        assert!(!super::bare_paren(word), "{word}");
    }
    for word in [
        "f()", "a=(1", "$((1", "'a'(b)", "\"a\"(", "$'\\'(x'", "'(a", "\"(a",
    ] {
        assert!(super::bare_paren(word), "{word}");
    }
}
