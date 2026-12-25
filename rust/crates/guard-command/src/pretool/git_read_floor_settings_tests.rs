use super::settings_step;

/// Whether every step of `command` before the last is a settings step.
fn settled(command: &str) -> bool {
    let model = crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "test".to_owned(),
    })
    .unwrap();
    // A command the parser cannot place has no steps, so nothing is settled.
    model
        .segments
        .split_last()
        .is_some_and(|(_, before)| !before.is_empty() && before.iter().all(settings_step))
}

#[test]
fn plain_settings_are_settled() {
    for command in [
        "A=1; git log",
        "A=1 B=two; git log",
        "export A=1; git log",
        "export A=1 B=two; git log",
        "export A=\"$HOME/notes\"; git log",
    ] {
        assert!(settled(command), "{command}");
    }
}

#[test]
fn a_setting_that_steers_expands_or_names_nothing_is_not() {
    for command in [
        "export A; git log",
        "export -f A; git log",
        "export -n A=1; git log",
        "export GIT_DIR=x; git log",
        "export A=1 PAGER=x; git log",
        "export PATH=x; git log",
        "A=1 GIT_CONFIG_GLOBAL=x; git log",
        "export A=$(cat x); git log",
        "export A=$B; git log",
        "A=1 make; git log",
        "declare -x A=1; git log",
    ] {
        assert!(!settled(command), "{command}");
    }
}
