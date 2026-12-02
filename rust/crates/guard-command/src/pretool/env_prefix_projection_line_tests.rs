//! Settings on later lines of a multi-line command.

use super::project;
use crate::pretool::PathContext;

/// A line break that ends a command reads as the `;` it means; the projected
/// text keeps the line break.
#[test]
fn settings_on_later_lines_are_read_like_settings_after_a_semicolon() {
    for (command, expected) in [
        ("LC_ALL=C ls\nrm -rf x", "ls\nrm -rf x"),
        ("git status\nLC_ALL=C ls src", "git status\nls src"),
        ("cd web &&\nNO_COLOR=1 npm test", "cd web &&\nnpm test"),
        ("echo \"a\nb\"\nLC_ALL=C ls", "echo \"a\nb\"\nls"),
        (
            "cat > a.txt <<'EOF'\nit's\nEOF\nLC_ALL=C ls src",
            "cat > a.txt <<'EOF'\nit's\nEOF\nls src",
        ),
        (
            "LC_ALL=C cat <<EOF\nx\nEOF\necho done",
            "cat <<EOF\nx\nEOF\necho done",
        ),
    ] {
        assert_eq!(
            project(command, PathContext::default()).as_deref(),
            Some(expected),
            "{command:?}"
        );
    }
    for command in [
        // A backslash joins the two lines into one word.
        "git status \\\nLC_ALL=C ls src",
        // A comment can hide a quote from the shell.
        "# don't\nLC_ALL=C ls src",
        // A quote left open never ends.
        "echo 'a\nLC_ALL=C ls src",
        // A setting inside a quoted line is part of that word.
        "echo 'a\nLC_ALL=C ls src'",
        // A heredoc left open runs to the end of the text.
        "cat <<EOF\nx\nLC_ALL=C ls src",
        // A body holding `<<` is not placed.
        "cat <<EOF\nx << 2\nEOF\nLC_ALL=C ls src",
        // The setting sits in a heredoc body, which is input.
        "cat <<EOF\nLC_ALL=C ls src\nEOF",
    ] {
        assert_eq!(
            project(command, PathContext::default()),
            None,
            "{command:?}"
        );
    }
}
