use super::without_redundant_path;
use crate::pretool::{which_on_path, PathContext};

#[test]
fn a_path_setting_keeps_its_answer_on_windows() {
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: r"C:\Windows\System32;C:\Windows".to_owned(),
        environment_digest: "0".repeat(64),
        ..Default::default()
    };
    let _scope = which_on_path::session_scope(Some(&environment));
    for command in [
        r#"export PATH="$PATH:/c/Windows/System32"; git status"#,
        r#"PATH="$PATH:C:\Windows" git status"#,
        "PATH=/usr/bin:$PATH git status",
        r"PATH=C:\Windows\System32;%PATH%; git status",
    ] {
        assert_eq!(
            without_redundant_path(command, PathContext::default()).map(|plain| plain.text),
            None,
            "{command}"
        );
    }
}
