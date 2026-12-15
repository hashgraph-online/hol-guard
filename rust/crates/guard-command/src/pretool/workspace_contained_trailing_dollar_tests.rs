//! A `$` that ends its word is a regular expression anchor, not an expansion.
//! Test filters spell it constantly (`go test -run '^$' -bench .`), and no
//! shell, nor a program that re-expands the word, reads a name after it.
use super::expands_variable;

#[test]
fn a_dollar_that_ends_its_word_expands_nothing() {
    for text in [
        "go test -run=^$ -bench=. ./...",
        "go test -run '^$' -bench . ./...",
        "go test -run \"TestParse$\" ./...",
        "go test -run TestParse$ ./...",
        "go test -run 'TestA$|TestB$' ./...",
        "go test -run '^(TestA|TestB)$' ./...",
        "go vet -printfuncs='logf$' ./...",
        "npx vitest run -t 'parses input$'",
        "go test -run=TestA$",
        "go test -run TestA$; echo done",
    ] {
        assert!(!expands_variable(text, "go"), "{text}");
    }
}

#[test]
fn a_dollar_a_shell_or_the_program_could_expand_still_counts() {
    for text in [
        "go test -run $NAME ./...",
        "go test -run \"$NAME\" ./...",
        "go test -run '$HOME' ./...",
        "go test -run 'x$'HOME ./...",
        "go test -run 'x$'\"HOME\" ./...",
        "go test -run x$'\\x2f' ./...",
        "go test -run x$\"y\" ./...",
        "go test -run ${NAME} ./...",
        "go test -run $(id) ./...",
        "go test -run $((1+1)) ./...",
        "go test -run $1 ./...",
        "go test -run $@ ./...",
        "go test -run \\$HOME ./...",
        "go test -run \"\\$HOME\" ./...",
        "go test -run '$$' ./...",
    ] {
        assert!(expands_variable(text, "go"), "{text}");
    }
}

#[test]
fn pattern_tools_keep_their_single_quoted_programs() {
    assert!(!expands_variable("awk '/x$/{f=1}' file", "awk"));
    assert!(!expands_variable("grep -E 'A$' a.go", "grep"));
    assert!(!expands_variable("grep -E A$ a.go", "grep"));
    assert!(expands_variable("grep -E \"$PATTERN\" a.go", "grep"));
    assert!(expands_variable("grep -E $PATTERN a.go", "grep"));
}

#[test]
fn only_the_first_stage_status_is_a_number_the_sink_reads() {
    use super::{pipestatus_first_stage, sh_reads_pipestatus};
    let after_dollar = |text: &str| text.chars().collect::<Vec<char>>();
    for text in [
        "{PIPESTATUS[1]}\"",
        "{PIPESTATUS[@]}\"",
        "{PIPESTATUS}\"",
        "{PIPESTATUS[0",
        "{pipestatus[0]}",
        "PIPESTATUS[0]",
        "{HOME}",
        "",
    ] {
        assert_eq!(pipestatus_first_stage(&after_dollar(text)), None, "{text}");
    }
    // The spelling is only as good as the shell that reads it.
    let first = pipestatus_first_stage(&after_dollar("{PIPESTATUS[0]}\""));
    assert_eq!(first, sh_reads_pipestatus().then_some(15));
}

/// Git records a message as the bytes it receives, so a regular expression
/// quoted in a commit message (`^\S+$ to ^[^\s@]+$`) or a price (`5$.`) is
/// text. No shell reads a name after a `$` followed by white space or that
/// punctuation, so the word Git receives is the word that was typed.
#[test]
fn a_dollar_no_shell_expands_is_literal_in_a_git_message() {
    for text in [
        "git commit -m \"Change ^\\S+@\\w+$ to ^[^\\s@]+@\\w+$\nto skip it\"",
        "git commit -m 'Fix a$ b'",
        "git commit -m \"costs 5$.\"",
        "git tag -a v1 -m \"a$, b$: c$/d\"",
        "git add -A && git commit -m \"Fix a$ b\"",
        "git commit -m \"costs 5\\$.\"",
        "git commit -m costs\\$ -q",
        "git commit -m \"fix: match '^\\S+@\\w+$' instead of '^\\S+$'\"",
        "git commit -m \"x $'y\"",
    ] {
        assert!(!expands_variable(text, "git"), "{text}");
    }
}

/// The literal reading is Git's alone and covers only a `$` that starts no
/// expansion: a name, a parameter, a substitution or a quoting form after it
/// still counts, and another program keeps the stricter reading.
#[test]
fn a_git_message_dollar_that_could_expand_still_counts() {
    for text in [
        "git commit -m \"Fix $HOME\"",
        "git commit -m \"Fix ${HOME}\"",
        "git commit -m \"Fix $(id)\"",
        "git commit -m \"Fix $1 b\"",
        "git commit -m \"Fix $@ b\"",
        "git commit -m Fix$'\\x2f'",
        "git commit -m Fix$\"x\"",
        "git commit -m \"a$ b $HOME\"",
        "git commit -m \"Fix \\$HOME\"",
        "git commit -m \"x $'\" ; $'\\x72m' -rf x",
        "git commit -m \"x\"$'\\x2f'",
    ] {
        assert!(expands_variable(text, "git"), "{text}");
    }
    assert!(expands_variable("go test -run \"a$ b\" ./...", "go"));
    assert!(expands_variable("perl -e \"print 'a$ b'\"", "perl"));
    assert!(expands_variable("sh -c \"echo '^a$'\"", "sh"));
}
