#![cfg(unix)]
//! A publish chain that creates a branch which already exists stops at that
//! creation: `git checkout -b` and `git switch -c` refuse an existing name, and
//! `&&` runs nothing after a failed step. The runtime verdict settles that
//! case; these tests hold the command shapes around it to their review.
//! This binary registers a push verdict, so it runs in its own process.
#[path = "../../../test_support/unique_nanos.rs"]
mod unique_nanos;

#[path = "support/git_helper_fixture.rs"]
#[allow(dead_code)]
mod git_helper_fixture;

#[path = "support/git_publish_fixture.rs"]
#[allow(dead_code)]
mod git_publish_fixture;

use git_publish_fixture::{git, repository, verdict};
use guard_command::pretool::install_git_push_verdict;

const PUBLISH: &str = "native_exact_safe_git_publish_chain";

#[test]
fn creating_an_existing_branch_keeps_every_other_proof() {
    install_git_push_verdict(verdict);
    let repository = repository("existing");
    git(
        &repository.home,
        &repository.primary,
        &["branch", "add-contributing"],
    );
    repository.asked();
    for command in [
        concat!(
            "git checkout -b add-contributing && git add CONTRIBUTING.md && ",
            "git commit -m \"Add CONTRIBUTING.md with setup and contribution guidelines\" && ",
            "git push origin add-contributing",
        ),
        "git switch -c add-contributing && git add CONTRIBUTING.md && git commit -m guide && git push origin add-contributing",
    ] {
        assert_eq!(
            repository.decision(command),
            ("allow".to_owned(), PUBLISH.to_owned()),
            "{command}"
        );
        // The verdict hears that the chain creates the branch, so it can
        // tell the creation will fail before the push runs.
        assert_eq!(
            repository.asked(),
            [("add-contributing".to_owned(), true)],
            "{command}"
        );
    }
    let reviewed: Vec<_> = [
        // A forced creation moves the existing branch and then pushes it.
        "git checkout -B add-contributing && git add . && git commit -m x && git push origin add-contributing",
        "git switch -C add-contributing && git add . && git commit -m x && git push origin add-contributing",
        "git switch --force-create add-contributing && git add . && git commit -m x && git push origin add-contributing",
        "git checkout --force -b add-contributing && git add . && git commit -m x && git push origin add-contributing",
        "git checkout --orphan add-contributing && git add . && git commit -m x && git push origin add-contributing",
        "git switch --orphan add-contributing && git add . && git commit -m x && git push origin add-contributing",
        // Any connector but `&&` runs the push after the failed creation.
        "git checkout -b add-contributing; git push origin add-contributing",
        "git checkout -b add-contributing && git add . ; git commit -m x && git push origin add-contributing",
        "git checkout -b add-contributing || git push origin add-contributing",
        "git checkout -b add-contributing | git push origin add-contributing",
        "git checkout -b add-contributing & git push origin add-contributing",
        "git checkout -b add-contributing\ngit push origin add-contributing",
        // The push keeps its own checks.
        "git checkout -b add-contributing && git push origin +add-contributing",
        "git checkout -b add-contributing && git push --force origin add-contributing",
        "git checkout -b add-contributing && git push -f origin add-contributing",
        "git checkout -b add-contributing && git push --force-with-lease origin add-contributing",
        "git checkout -b add-contributing && git push --mirror origin",
        "git checkout -b add-contributing && git push --all origin",
        "git checkout -b add-contributing && git push --delete origin add-contributing",
        "git checkout -b add-contributing && git push origin :add-contributing",
        "git checkout -b add-contributing && git push upstream add-contributing",
        // Removing or moving the branch first lets the creation succeed.
        "git branch -D add-contributing && git checkout -b add-contributing && git add . && git commit -m x && git push origin add-contributing",
        "git branch -m add-contributing old && git checkout -b add-contributing && git push origin add-contributing",
        "git push --force-with-lease origin add-contributing",
        "git checkout main && git reset --hard HEAD~1",
        "gh repo create app --public --source . --push",
    ]
    .into_iter()
    .filter(|command| repository.decision(command).0 == "allow")
    .collect();
    assert!(reviewed.is_empty(), "allowed without review: {reviewed:#?}");
}
