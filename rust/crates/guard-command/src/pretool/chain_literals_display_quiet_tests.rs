//! An earlier stream sent to the null device or copied to another descriptor,
//! and an earlier lowercase shell variable, leave a printed value printed.
//! Every other redirection target and every assignment a shell or a program
//! reads still refuse the slot.

use super::super::project;
use super::DISPLAY_VALUE as V;

fn projected(command: &str) -> Option<String> {
    project(command, |_| true)
}

#[test]
fn a_discarded_earlier_stream_leaves_the_print_slot() {
    for (command, expected) in [
        (
            r#"echo "$(grep -c x a)"; cat a 2>/dev/null; echo "$(grep -c x b)""#,
            format!(r#"echo "{V}"; cat a 2>/dev/null; echo "{V}""#),
        ),
        (
            r#"ls 2>&1 | head -3; echo "n: $(cat x)""#,
            format!(r#"ls 2>&1 | head -3; echo "n: {V}""#),
        ),
        (
            r#"ls 2>& 1 | head -3; echo "n: $(cat x)""#,
            format!(r#"ls 2>& 1 | head -3; echo "n: {V}""#),
        ),
        (
            r#"cat a &>/dev/null; echo "n: $(cat x)""#,
            format!(r#"cat a &>/dev/null; echo "n: {V}""#),
        ),
        (
            r#"cat a >> /dev/null; printf '%s\n' "$(cat x)""#,
            format!(r#"cat a >> /dev/null; printf '%s\n' "{V}""#),
        ),
        (
            r#"cat a >&2; echo "n=$(cat x)""#,
            format!(r#"cat a >&2; echo "n={V}""#),
        ),
    ] {
        assert_eq!(projected(command), Some(expected), "{command}");
    }
}

#[test]
fn an_earlier_lowercase_shell_variable_leaves_the_print_slot() {
    for (command, expected) in [
        (
            r#"f=1; echo "rows=$(grep -c x README.md)""#,
            format!(r#"f=1; echo "rows={V}""#),
        ),
        (
            r#"count=0 && echo "a: $(cat x)""#,
            format!(r#"count=0 && echo "a: {V}""#),
        ),
        (
            r#"f=README.md; echo "$(grep -c x README.md)"; cat README.md 2>/dev/null"#,
            format!(r#"f=README.md; echo "{V}"; cat README.md 2>/dev/null"#),
        ),
    ] {
        assert_eq!(projected(command), Some(expected), "{command}");
    }
}

#[test]
fn other_redirections_and_read_assignments_still_refuse_the_slot() {
    for command in [
        r#"cat a >out; echo "n: $(cat x)""#,
        r#"cat a >|/dev/null; echo "n: $(cat x)""#,
        r#"cat a 2>/dev/nullx; echo "n: $(cat x)""#,
        r#"cat a >&-; echo "n: $(cat x)""#,
        r#"cat a >& out; echo "n: $(cat x)""#,
        r#"cat a 2>"/dev/null"; echo "n: $(cat x)""#,
        r#"cat a </dev/null; echo "n: $(cat x)""#,
        r#"PATH=/x; echo "n: $(cat x)""#,
        r#"GIT_DIR=/x; echo "n: $(git log -1)""#,
        r#"no_proxy=x; echo "n: $(cat x)""#,
        r#"functions=x; echo "n: $(cat x)""#,
        r#"f+=1; echo "n: $(cat x)""#,
        r#"Name=1; echo "n: $(cat x)""#,
        r#"export f=1; echo "n: $(cat x)""#,
    ] {
        assert_eq!(projected(command), None, "{command}");
    }
}
