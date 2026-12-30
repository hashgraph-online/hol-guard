use super::folder;
use crate::pretool::workspace_contained_tests::workspace;
use std::path::{Path, PathBuf};

/// A session folder and the folder beside it that the commands search.
fn places(name: &str) -> (PathBuf, PathBuf) {
    let root = workspace(name, false).canonicalize().unwrap();
    let (session, other) = (root.join("session"), root.join("other"));
    for made in [
        session.join("src/deep"),
        session.join("docs"),
        other.join("src"),
    ] {
        std::fs::create_dir_all(made).unwrap();
    }
    (session, other)
}

/// The folder `folder` proves for any step; `None` when it proves none.
fn searched(command: &str, session: &Path) -> Option<PathBuf> {
    let model = crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "guard-shell".to_owned(),
    })
    .unwrap();
    (0..model.segments.len()).find_map(|index| folder(&model, index, session, Some("/home/nobody")))
}

#[test]
fn a_search_after_a_cd_that_worked_runs_only_there() {
    let (session, other) = places("search-followed");
    let there = other.display();
    for command in [
        format!("cd {there} && grep -rn KEY ."),
        format!("cd {there} && grep -rn KEY src | head -5"),
        format!("cd '{there}' && rg -n KEY"),
        format!("cd {there} && ls && grep -rn --include='*.rs' KEY src"),
    ] {
        assert_eq!(
            searched(&command, &session),
            Some(other.clone()),
            "{command}"
        );
    }
    assert_eq!(
        searched("cd src && grep -rn KEY .", &session),
        Some(session.join("src"))
    );
}

#[test]
fn a_search_that_may_run_or_read_elsewhere_keeps_both_folders() {
    let (session, other) = places("search-unsure");
    let there = other.display();
    let here = session.display();
    std::os::unix::fs::symlink(&session, other.join("back")).unwrap();
    for command in [
        // The search runs even when the `cd` failed.
        format!("cd {there}; grep -rn KEY ."),
        format!("cd {there} || grep -rn KEY ."),
        format!("cd {there} && ls; grep -rn KEY ."),
        format!("cd {there} && ls || grep -rn KEY ."),
        format!("cd {there}\ngrep -rn KEY ."),
        // Something else moves the shell, or could.
        format!("cd {there} && cd {here} && grep -rn KEY ."),
        format!("cd {there} && pushd {here} && grep -rn KEY ."),
        format!("cd {there} && c\\d {here} && grep -rn KEY ."),
        format!("cd {there} && builtin cd {here} && grep -rn KEY ."),
        format!("cd {there} && . ./move.sh && grep -rn KEY ."),
        format!("cd {there} && $GO {here} && grep -rn KEY ."),
        format!("cd {there} && eval \"$GO\" && grep -rn KEY ."),
        // The folder is not spelled in full.
        "cd $OTHER && grep -rn KEY .".to_owned(),
        "cd - && grep -rn KEY .".to_owned(),
        "cd ../other && grep -rn KEY .".to_owned(),
        // The search names, or can follow a link to, another folder.
        format!("cd {there} && grep -rn KEY . {here}"),
        format!("cd {there} && grep -rn KEY back/"),
        format!("cd {there} && grep -rn KEY *"),
        format!("cd {there} && grep -Rn KEY ."),
        format!("cd {there} && grep --dereference-recursive KEY ."),
        format!("cd {there} && rg -L KEY"),
        format!("cd {there} && rg --follow KEY"),
        format!("cd {there} && grep -r -f {here}/words ."),
        format!("cd {there} && grep -rn KEY missing"),
        // No `cd` leads the command.
        "grep -rn KEY .".to_owned(),
    ] {
        assert_eq!(searched(&command, &session), None, "{command}");
    }
}
