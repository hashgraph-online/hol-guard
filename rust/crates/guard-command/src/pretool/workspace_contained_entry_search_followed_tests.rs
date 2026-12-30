use super::folder;
use crate::pretool::workspace_contained_tests::workspace;
use std::path::PathBuf;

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
fn searched(command: &str) -> Option<PathBuf> {
    let model = crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "guard-shell".to_owned(),
    })
    .unwrap();
    (0..model.segments.len()).find_map(|index| folder(&model, index, Some("/home/nobody")))
}

#[test]
fn a_search_after_a_cd_that_worked_runs_only_there() {
    let (_, other) = places("search-followed");
    std::fs::write(other.join("plain.txt"), "").unwrap();
    let there = other.display();
    for command in [
        format!("cd {there} && grep -rn KEY ."),
        format!("cd {there} && grep -rn KEY src | head -5"),
        format!("cd '{there}' && rg -n KEY"),
        format!("cd {there} && ls && grep -rn --include='*.rs' KEY src"),
        format!("cd {there} && grep -rn KEY plain.txt"),
        // Quotes keep these from the shell.
        format!("cd {there} && grep -rn 'a.*b$' src"),
        format!("cd {there} && grep -rn \"it's [0-9]\" src"),
        // What follows a finished search does not change what it read.
        format!("cd {there} && grep -rn KEY . 2>/dev/null | head; cp -r {there} copy"),
        format!("cd {there} && grep -rn KEY . | wc -l && cargo test"),
        format!("cd {there} && grep -rn KEY .\ncargo test"),
    ] {
        assert_eq!(searched(&command), Some(other.clone()), "{command}");
    }
}

#[test]
fn a_search_that_may_run_or_read_elsewhere_keeps_both_folders() {
    let (session, other) = places("search-unsure");
    let there = other.display();
    let here = session.display();
    std::os::unix::fs::symlink(&session, other.join("back")).unwrap();
    std::fs::create_dir_all(other.join("a[bc]")).unwrap();
    std::fs::write(other.join("notes.txt"), "").unwrap();
    std::fs::hard_link(other.join("notes.txt"), other.join("again.txt")).unwrap();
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
        // A step before or beside the search can bring in a file the scan
        // did not see.
        format!("cd {there} && cp -r {here} in && grep -rn KEY ."),
        format!("cd {there} && ln {here}/copy in && grep -rn KEY ."),
        format!("cd {there} && git checkout main && grep -rn KEY ."),
        format!("cd {there} && ./cat {here} && grep -rn KEY ."),
        format!("cd {there} && cat {here}/copy > in && grep -rn KEY ."),
        format!("cd {there} && echo $(cp -r {here} in) && grep -rn KEY ."),
        format!("cd {there} && cat <(cp -r {here} in) && grep -rn KEY ."),
        format!("cd {there} && rg --pre ./copy KEY && grep -rn KEY ."),
        format!("cd {there} && PATH=./bin ls && grep -rn KEY ."),
        format!("cd {there} && cp -r {here} in | grep -rn KEY ."),
        format!("cd {there} && grep -rn KEY . | cp -r {here} in"),
        format!("cd {there} && grep -rn KEY . & cp -r {here} in"),
        // `rg` runs a program or opens a file for these.
        format!("cd {there} && rg --hostname-bin=./name KEY"),
        format!("cd {there} && rg --ignore-file={here}/copy KEY"),
        format!("cd {there} && grep -r --regex=KEY {here}"),
        // The folder is not spelled in full, so `CDPATH` or the folder the
        // command starts in decides where it leads.
        "cd src && grep -rn KEY .".to_owned(),
        "cd ./src && grep -rn KEY .".to_owned(),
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
        format!("cd {there} && grep -rS KEY ."),
        format!("cd {there} && grep -rn KEY missing"),
        // The shell puts other words here before the search reads them.
        format!("cd {there} && grep -rn * ."),
        format!("cd {there} && grep -rn \"it's\" * ."),
        format!("cd {there} && grep -rn {{KEY,back/}} ."),
        format!("cd {there} && grep -rn $KEY ."),
        format!("cd {there} && grep -rn \"$KEY\" ."),
        // A wildcard, a file with a second name, or an option read in part.
        format!("cd {there} && grep -rn KEY a[bc]"),
        format!("cd {there} && grep -rn KEY notes.txt"),
        format!("cd {there} && grep -r --rege=KEY src src"),
        // No `cd` leads the command.
        "grep -rn KEY .".to_owned(),
    ] {
        assert_eq!(searched(&command), None, "{command}");
    }
}
