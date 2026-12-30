/// `command` before a program changes nothing; before anything else it counts.
#[test]
fn command_before_a_program_changes_nothing() {
    for text in [
        "command git status --short",
        "! command git diff --quiet",
        "!\tcommand git status",
        "command\tls docs",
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
        "command 2>/dev/null cd app",
        "command cd>/dev/null app",
        "command 2>/dev/null git status",
        "command command cd app",
        "command wait -p PATH",
        "command compgen -V PATH -W x",
        "command c$x app",
        "command gi\\t status",
    ] {
        assert!(super::command_word_changes_shell_state(text), "{text}");
    }
}
