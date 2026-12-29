#![cfg(unix)]
//! A Git or GitHub read saved into a temporary folder made in the same line,
//! and often shown again: `mkdir -p /tmp/run && git log > /tmp/run/log.txt;
//! tail -5 /tmp/run/log.txt`. The folder is new, `mkdir` puts no link there
//! and the other steps only print, so the save lands where it says.

use crate::git_helper_fixture::{evaluate_on_path, github_controls};
use crate::pretool_home_layout_reads::{decide, layout};

fn mismatches(name: &str, commands: &[&str], allowed: bool) -> Vec<String> {
    let layout = layout(name);
    let repo = layout.org.join("app-portal");
    let folder = format!("/tmp/hg-{name}-{}", std::process::id());
    commands
        .iter()
        .filter_map(|command| {
            let command = command
                .replace("@REPO", repo.to_str().unwrap())
                .replace("@T", &folder);
            let result = decide(&repo, &layout.home, &command);
            ((result.decision == "allow") != allowed)
                .then(|| format!("{command}: {} {}", result.decision, result.reason_code))
        })
        .collect()
}

#[test]
fn a_read_is_saved_into_a_folder_made_in_the_same_line() {
    let failures = mismatches(
        "saved-reads",
        &[
            "mkdir -p @T && git log --oneline -5 > @T/x.log",
            "mkdir -p @T; git log --oneline -5 > @T/x.log",
            "mkdir -p @T @T/b && git log -5 > @T/x.log && git diff > @T/b/y.diff",
            "mkdir -p @T && git show HEAD:package.json > @T/a.json",
            "mkdir -p @T && gh pr view 7 --json files > @T/x.json",
            "mkdir -p @T && gh api repos/o/r/pulls/7 > @T/x.json",
            "D=@T; mkdir -p $D && git log -5 > $D/x.log",
            "cd @REPO && mkdir -p @T && git log -5 > @T/x.log",
        ],
        true,
    );
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn the_saved_read_is_shown_again() {
    let failures = mismatches(
        "saved-reads-shown",
        &[
            "mkdir -p @T && git log -5 > @T/x.log; wc -c @T/x.log",
            "mkdir -p @T && git log -5 > @T/x.log 2>&1; tail -5 @T/x.log",
            "mkdir -p @T && git log -5 > @T/x.log; grep -c a @T/x.log",
            "mkdir -p @T && git log -5 > @T/x.log; sed -n 1,5p @T/x.log",
            "mkdir -p @T && gh api repos/o/r/pulls/7 > @T/x.json; jq -c . @T/x.json",
            "mkdir -p @T && echo hi > @T/a.txt; cat @T/a.txt",
            "mkdir -p @T && gh api repos/o/r/actions/jobs/7/logs > @T/x.log 2>@T/x.err; wc -c @T/x.log @T/x.err",
            "cd @REPO && mkdir -p @T && git log -5 > @T/x.log && tail -5 @T/x.log",
            "cd @REPO && mkdir -p @T && gh pr view 7 > @T/x.log; tail -5 @T/x.log",
            "cd . && mkdir -p @T && git log -5 > @T/x.log",
            "mkdir --parents -- @T && git log -5 > @T/x.log; tail -5 @T/x.log",
            "cd . && mkdir --parents -- @T && git log -5 > @T/x.log",
            "mkdir -p @T && git stash list > @T/x.log; tail -5 @T/x.log",
            "mkdir -p @T && git worktree list > @T/x.log; tail -5 @T/x.log",
            "mkdir -p @T && git log -5 > @T/x.log; grep -rn a @T/x.log",
            "cd . && mkdir -p @T && git log -5 > @T/x.log && tail -5 @T/x.log",
        ],
        true,
    );
    assert!(failures.is_empty(), "{failures:#?}");
}

/// A hook also reports the search path, so Git's own settings are read before
/// a Git step is allowed. That check must find the Git step behind the `cd`
/// and the `mkdir`.
#[test]
fn a_git_read_behind_a_cd_and_a_made_folder_is_checked_and_allowed() {
    let layout = layout("saved-reads-checked");
    let repo = layout.org.join("app-portal");
    let folder = format!("/tmp/hg-saved-reads-checked-{}", std::process::id());
    let status = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repo)
        .status()
        .unwrap();
    assert!(status.success());
    let answer = |command: &str| {
        let command = command
            .replace("@REPO", repo.to_str().unwrap())
            .replace("@T", &folder);
        evaluate_on_path(
            ("qoder", "PreToolUse"),
            &serde_json::json!({"tool_name":"Bash", "tool_input":{"command":command}}),
            (Some(&github_controls("default")), None),
            (layout.home.to_str(), repo.to_str(), true),
            std::env::var("PATH").unwrap(),
        )
        .minimum_action
    };
    for command in [
        "mkdir -p @T && git log -5 > @T/x.log; tail -5 @T/x.log",
        "cd . && mkdir -p @T && git log -5",
        "cd . && mkdir -p @T && git log -5 > @T/x.log && tail -5 @T/x.log",
        "cd @REPO && mkdir -p @T && git log -5 > @T/x.log; tail -5 @T/x.log",
        "cd @REPO && mkdir -p @T && git diff --stat > @T/x.log 2>&1; wc -c @T/x.log",
    ] {
        assert_eq!(answer(command), "allow", "{command}");
    }
    let held = [
        "cd @REPO && mkdir -p @T && git log -5; rm -rf src",
        "cd @REPO && mkdir -p /etc/hg-made && git log -5; ls",
        "cd @REPO && mkdir -p ~/.ssh/made && git log -5",
        "cd ~/.ssh && mkdir -p @T; cat id_rsa",
        "cd @REPO && mkdir -p @T && git log -5 > @T/x.sh; sh @T/x.sh",
    ];
    for command in held {
        assert_ne!(answer(command), "allow", "{command}");
    }
    // A configured pager or diff program would run, so the same line asks.
    let status = std::process::Command::new("git")
        .args(["config", "diff.external", "./show.sh"])
        .current_dir(&repo)
        .status()
        .unwrap();
    assert!(status.success());
    let command = "cd @REPO && mkdir -p @T && git diff > @T/x.log; tail -5 @T/x.log";
    assert_ne!(answer(command), "allow", "{command}");
}

#[test]
fn a_save_that_could_land_elsewhere_keeps_its_review() {
    let failures = mismatches(
        "saved-reads-held",
        &[
            "mkdir -p @T && git log -5 > @T/../../etc/hosts",
            "mkdir -p @T/.ssh && git log -5 > @T/.ssh/config",
            "ln -s ~/.ssh @T && git log -5 > @T/config",
            "mkdir -p @T && ln -s ~/.ssh @T/k && git log -5 > @T/k/config",
            "mkdir -p @T && cp -R src @T/k && git log -5 > @T/k/config",
            "mkdir -p @T && git worktree add @T/w && git log > @T/w/x.log",
            "mkdir -p @T && git log -5 > ~/.bashrc",
            "cd ~/.ssh && mkdir -p @T && cat id_rsa > @T/x.log",
            "cd /etc && mkdir -p evil && git log > @T/x.log",
            "cd . && mkdir -p -- -p && git log > @T/x.log",
            "mkdir -p @T && git stash pop && git log > @T/x.log",
            "mkdir -p @T && git log -5 > @T/x.log; grep -rn a @T/x.log ~/.ssh",
        ],
        false,
    );
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn a_step_that_writes_or_runs_keeps_its_review_beside_a_saved_read() {
    let failures = mismatches(
        "saved-reads-writers",
        &[
            "mkdir -p @T && git log -5 --output=x.sh > @T/x.log",
            "mkdir -p @T && git checkout main && git log > @T/x.log",
            "mkdir -p @T && sed -i '' s/a/b/ package.json && git log > @T/x.log",
            "mkdir -p @T && sed -n 'w .git/config' package.json && git log > @T/x.log",
            "mkdir -p @T && awk '{print > \".git/config\"}' package.json && git log > @T/x.log",
            "mkdir -p @T && find . -name '*.md' -delete && git log > @T/x.log",
            "mkdir -p @T && find . -exec rm {} + && git log > @T/x.log",
            "mkdir -p @T && find . -name '*.md' -delete",
            "mkdir -p @T && gh api -X DELETE repos/o/r > @T/x.json",
            "mkdir -p @T && gh auth token > @T/x.json",
            "mkdir -p @T && git log -5 > @T/x.sh && sh @T/x.sh",
            "mkdir -p @T && git log -5 > @T/x.log; cat @T/x.log | sh",
            "mkdir -p notes/keys && git checkout main",
            "git checkout main && mkdir -p notes/keys",
            "cd @REPO && mkdir -p @T; rm -rf src",
        ],
        false,
    );
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn a_file_put_there_by_another_step_is_not_shown() {
    let failures = mismatches(
        "saved-reads-planted",
        &[
            "ln -s ~/.ssh @T; cat @T/notes",
            "mkdir -p @T; ln -s ~/notes.md @T/k; cat @T/k",
            "mkdir -p @T; ln -s ~/notes.md @T/k; dd if=@T/k",
            "mkdir -p @T; cp -R src @T/k; cat @T/k/a",
            "mkdir -p @T; mv src @T/k; cat @T/k/a",
            "mkdir -p @T; tar -xf a.tar -C @T; cat @T/k",
            "python3 a.py; cat @T/k",
            "mkdir -p @T && git log -5 > @T/x.log; cat @T/x.log ~/.ssh/id_rsa",
            "mkdir -p @T/.ssh; cat @T/.ssh/id_rsa",
            // Not the file this line saved.
            "mkdir -p @T; cat @T/notes.txt",
            "mkdir -p @T && git log -5 > @T/x.log; cat @T/notes.txt",
            "mkdir -p @T && git log -5 > @T/x.log; cat @T/x.log @T/notes.txt",
        ],
        false,
    );
    assert!(failures.is_empty(), "{failures:#?}");
}
