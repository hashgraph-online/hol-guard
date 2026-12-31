#![cfg(unix)]

//! `cd web && cat package.json; cd ../api && cat go.mod` from the folder that
//! holds both projects. Each read runs in the folder its own `cd` entered, or
//! not at all, so a file that only one of the folders has is still read there.

use crate::git_helper_fixture::evaluate_pre_tool_envelope_with_context;
use crate::pretool_sibling_sequence_reads::{space, write, Space};
use serde_json::json;

/// The two projects side by side, seen from the folder above them, which is
/// no repository of its own.
fn folder_of_projects(label: &str) -> (Space, crate::git_helper_fixture::FixtureCleanup) {
    let (mut space, cleanup) = space(label);
    write(&space.project.join("only-web.txt"), "web\n");
    write(&space.sibling.join("only-api.txt"), "api\n");
    space.project = space.project.parent().unwrap().to_owned();
    (space, cleanup)
}

fn action(space: &Space, command: &str) -> String {
    evaluate_pre_tool_envelope_with_context(
        "claude-code",
        "PreToolUse",
        &json!({"tool_name": "Bash", "tool_input": {"command": command}}),
        None,
        None,
        space.home.to_str(),
        space.project.to_str(),
    )
    .decision
    .to_string()
}

#[test]
fn a_read_after_a_later_cd_is_proved_in_the_folder_it_runs_in() {
    let (space, _cleanup) = folder_of_projects("later-folder");
    let code = space.project.display();
    let long = vec!["head -1 only-api.txt"; 14].join("; ");
    for command in [
        format!("cd {code}/app-portal && cat only-web.txt; cd {code}/service-api && cat only-api.txt"),
        format!("cd {code}/app-portal; cat only-web.txt; cd {code}/service-api; cat only-api.txt | head -3"),
        "cd app-portal && cat only-web.txt; cd ../service-api && cat only-api.txt".replace("cd app", "cd ./app"),
        "cd ~/code/app-portal && ls; cd ~/code/service-api && wc -l only-api.txt src/index.ts".to_owned(),
        format!("cd {code}/app-portal && grep -c zz only-web.txt || echo none; cd {code}/service-api && cat only-api.txt"),
        format!("cd {code}/app-portal && cat only-web.txt; cd {code}/service-api && {long}"),
        format!("cd {code}/app-portal || echo none; cd {code}/service-api && cat only-api.txt"),
        format!("cd {code}/app-portal && cat only-web.txt; 'cd' {code}/service-api && cat only-api.txt"),
        format!("\\cd {code}/app-portal && cat only-web.txt; \\cd {code}/service-api && cat only-api.txt"),
    ] {
        assert_eq!(action(&space, &command), "allow", "{command}");
    }
}

#[test]
fn a_later_cd_keeps_the_review_of_what_it_leads_to() {
    let (space, _cleanup) = folder_of_projects("later-folder-kept");
    let code = space.project.display();
    let web = format!("cd {code}/app-portal && cat only-web.txt");
    for command in [
        format!("{web}; cd {code}/service-api && cat .env"),
        format!("{web}; cd ~/.ssh && cat id_rsa"),
        format!("{web}; cd {code}/service-api && rm -rf src"),
        format!("{web}; cd {code}/service-api && cat only-api.txt > .git/config"),
        format!("{web}; cd {code}/missing && cat only-api.txt"),
        format!("{web}; cd - && cat .env"),
        format!("{web} || cd {code}/service-api && cat .env"),
        format!("{web} || cat {code}/service-api/.env; cd {code}/service-api && ls"),
        // The `cd` is skipped when the read before it fails, so the last read
        // may run in the first folder.
        format!(
            "cd {code}/service-api && cat only-api.txt; ls zz && cd {code}/app-portal; cat .env"
        ),
        // `!` runs the read where the failed `cd` left the shell.
        format!("! cd {code}/app-portal && cat .env; cd {code}/app-portal && ls"),
        format!("{web}; ! cd {code}/service-api && cat only-api.txt"),
        format!("cd {code}/app-portal || cat {code}/service-api/.env; cd {code}/service-api && ls"),
        // A step that may leave a program or a setting behind is no read.
        format!("{web}; PATH=. ; cd {code}/service-api && cat only-api.txt"),
        format!("{web}; pushd {code}/service-api && cat .env"),
    ] {
        assert_ne!(action(&space, &command), "allow", "{command}");
    }
}

/// The shell climbs out of the path it was given, so `cd ..` after a link goes
/// to the folder that holds the link and not to the one that holds its target.
#[test]
fn a_climb_after_a_link_keeps_the_review_of_the_folder_the_shell_enters() {
    let (space, _cleanup) = folder_of_projects("later-folder-link");
    let code = space.project.display();
    write(&space.project.join("app-portal/deep/only-deep.txt"), "x\n");
    write(&space.project.join("app-portal/report.txt"), "x\n");
    let link = |from: &str, to: &str| {
        std::os::unix::fs::symlink(space.project.join(from), space.project.join(to)).unwrap();
    };
    link("app-portal/deep", "alias");
    link("service-api/.env", "report.txt");
    for command in [
        format!("cd {code}/alias && cat only-deep.txt; cd .. && cat report.txt"),
        format!("cd {code}/alias && cat only-deep.txt && cd .. && cat report.txt"),
        format!("cd {code}/alias; cd ..; cat report.txt"),
        "cd ~/code/alias && cat only-deep.txt; cd .. && cat report.txt".to_owned(),
    ] {
        assert_ne!(action(&space, &command), "allow", "{command}");
    }
    let command =
        format!("cd {code}/app-portal/deep && cat only-deep.txt; cd .. && cat report.txt");
    assert_eq!(action(&space, &command), "allow", "{command}");
}

/// The Git floor inspects a repository's helpers only where it follows the
/// `cd`, so a list too long for it keeps its review.
#[test]
fn a_long_list_with_a_git_read_after_a_later_cd_keeps_its_review() {
    let (space, _cleanup) = folder_of_projects("later-folder-git");
    let code = space.project.display();
    let long = vec!["cat only-api.txt"; 14].join("; ");
    let command =
        format!("cd {code}/app-portal && ls; cd {code}/service-api && {long}; git log -1 -p");
    assert_ne!(action(&space, &command), "allow", "{command}");
}
