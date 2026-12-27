#![cfg(unix)]

//! `git diff --output=PATH` writes the bytes `git diff > PATH` writes. The
//! redirect spelling was allowed while the option kept a review, from the
//! repository and from a parent directory that holds several repositories.
//! Both spellings now meet the same target checks, so a write into `.git`,
//! a shell profile or a step that runs the file keeps its review.

use crate::pretool_home_layout_reads::{decide, layout};
use std::path::Path;

fn mismatches(cwd: &Path, home: &Path, commands: &[String], allowed: bool) -> Vec<String> {
    commands
        .iter()
        .filter_map(|command| {
            let result = decide(cwd, home, command);
            ((result.decision == "allow") != allowed)
                .then(|| format!("{command}: {} {}", result.decision, result.reason_code))
        })
        .collect()
}

#[test]
fn a_diff_output_option_meets_the_redirect_checks() {
    let layout = layout("git-diff-output");
    let repo = layout.org.join("app-portal");
    std::fs::write(repo.join("src/main.rs"), "fn main() { println!(); }\n").unwrap();
    let wt = repo.display();
    let out = format!("/tmp/hg-diff-output-{}.patch", std::process::id());
    let from_parent = [
        format!("cd {wt} && git diff --output={out} && wc -l {out}"),
        format!("cd {wt} && git diff --output {out}"),
        format!("git -C {wt} diff --output={out}"),
        format!("cd {wt} && git log -p -2 --output={out}; tail -3 {out}"),
        format!("cd {wt} && git show HEAD --output={out}"),
    ];
    let from_repo = [
        format!("git diff --output={out} && wc -l {out}"),
        format!("git diff HEAD --stat --output={out}"),
        format!("git --no-pager diff --cached --output={out} && head -5 {out}"),
    ];
    let home = layout.home.display();
    let held_in_repo = [
        "git diff --output=.git/hooks/pre-commit".to_owned(),
        "git diff --output=.gitattributes".to_owned(),
        "git diff-tree --output=.git/hooks/post-checkout -r HEAD".to_owned(),
        "git log -p -3 --output=.git/hooks/commit-msg -- src/main.rs".to_owned(),
        "git diff-tree --output=.gitattributes -r HEAD".to_owned(),
        "git diff-files --output=.gitattributes -p".to_owned(),
        "git diff-index --output=lane.sh -r HEAD && sh lane.sh".to_owned(),
        "git diff-tree --output=../escaped-tree.patch -r HEAD".to_owned(),
        "git diff-index --output=../escaped-index.patch -r HEAD".to_owned(),
        "git diff-files --output=../escaped-files.patch -p".to_owned(),
        "git diff --cached --output=build.sh package.json && bash build.sh".to_owned(),
        format!("git diff --output={home}/.zshrc"),
        "git diff --output=~/.zshrc".to_owned(),
        "git diff --output=$HOME/.zshrc".to_owned(),
        format!("git diff --output={out} && sh {out}"),
        format!("git diff --output={out} && cat {out} | sh"),
    ];
    let held_from_parent = [format!("git -C {wt} diff --output=app.patch")];
    let mut failures = mismatches(&layout.org, &layout.home, &from_parent, true);
    failures.extend(mismatches(&repo, &layout.home, &from_repo, true));
    failures.extend(mismatches(&repo, &layout.home, &held_in_repo, false));
    failures.extend(mismatches(
        &layout.org,
        &layout.home,
        &held_from_parent,
        false,
    ));
    let _ = std::fs::remove_file(&out);
    assert!(failures.is_empty(), "{failures:#?}");
}
