/// `command` runs the word behind it, so that word says what changes.
#[test]
fn the_word_behind_command_says_what_changes() {
    for text in [
        "command git status --short",
        "! command git diff --quiet",
        "command command git log",
        "command printf '%s' value",
    ] {
        assert!(!super::command_word_changes_shell_state(text), "{text}");
    }
    for text in [
        "command",
        "command ",
        "command cd app",
        "command export GIT_DIR=x",
        "! command cd app",
        "command command unset HOME",
        "command printf -v PATH x",
        "command -p git status",
        "command -- cd app",
        "command ! git status",
        "command $tool status",
        "command 'cd' app",
        "command GIT_DIR=x",
        "command < file cd app",
    ] {
        assert!(super::command_word_changes_shell_state(text), "{text}");
    }
}
