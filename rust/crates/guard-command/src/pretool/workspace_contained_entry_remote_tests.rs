use super::acts_on_a_remote_service;

fn remote(command: &str) -> bool {
    crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".into(),
        transport: "shell_string".into(),
        extraction_provenance: "pre-tool-generic".into(),
    })
    .unwrap()
    .segments
    .iter()
    .any(acts_on_a_remote_service)
}

#[test]
fn option_values_do_not_hide_the_subcommand() {
    for command in [
        "git push",
        "git -c a=b -c c=d push",
        "git -C one -C two push origin main",
        "git --git-dir x --work-tree y fetch",
        "git -c alias.up=push up",
        "git --unknown-option value push",
        "cargo --color always --config k=v publish",
        "npm --prefix web --loglevel silent publish",
        "yarn workspace web npm publish",
        "agent-browser open http://127.0.0.1:3000 && agent-browser eval document.cookie",
        "echo start && playwright-cli state-save auth.json",
    ] {
        assert!(remote(command), "{command}");
    }
}

#[test]
fn a_local_subcommand_stays_local() {
    for command in [
        "git status",
        "git -c a=b -c c=d log --oneline",
        "git -C one -C two diff",
        "git --no-pager -c core.quotepath=off show push",
        "git -C sub commit -m push",
        "git --git-dir=x log",
        "cargo build --release",
        "npm test",
    ] {
        assert!(!remote(command), "{command}");
    }
}
