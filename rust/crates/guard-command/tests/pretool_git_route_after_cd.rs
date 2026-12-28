//! `cd docs && git -C ../api log` resolves its `-C` below `docs`, the
//! directory the shell is in by then, and not where the command started.

use crate::git_helper_fixture as fixture;
use fixture::*;
use serde_json::json;

fn git(repository: &std::path::Path, home: &std::path::Path, arguments: &[&str]) {
    let mut command = std::process::Command::new("git");
    for name in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_NAMESPACE",
    ] {
        command.env_remove(name);
    }
    let status = command
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .arg("-C")
        .arg(repository)
        .args(arguments)
        .status()
        .unwrap();
    assert!(status.success(), "git {arguments:?}");
}

/// `home/Code/app` with the directories `docs/guide` and `src`, beside the
/// unrelated repository `home/Code/api`.
fn checkouts(label: &str) -> (std::path::PathBuf, std::path::PathBuf, FixtureCleanup) {
    let root = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "guard-git-route-after-cd-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let cleanup = FixtureCleanup(root.clone());
    let home = root.join("home");
    for name in ["app", "api"] {
        let repository = home.join("Code").join(name);
        std::fs::create_dir_all(repository.join("docs/guide")).unwrap();
        std::fs::create_dir_all(repository.join("src")).unwrap();
        git(&repository, &home, &["init", "--quiet"]);
        for (key, value) in [
            ("user.email", "fixture@example.test"),
            ("user.name", "fixture"),
        ] {
            git(&repository, &home, &["config", key, value]);
        }
        for file in ["README.md", "docs/guide/start.md", "src/main.txt"] {
            std::fs::write(repository.join(file), "fixture\n").unwrap();
        }
        git(&repository, &home, &["add", "-A"]);
        git(&repository, &home, &["commit", "--quiet", "-m", "fixture"]);
    }
    std::fs::write(home.join(".gitconfig"), "").unwrap();
    // Git for Windows cannot run under the `\\?\` form `canonicalize` returns.
    let home = canonical_spelling(home);
    let app = home.join("Code/app");
    (home, app, cleanup)
}

fn decide(
    home: &std::path::Path,
    cwd: &std::path::Path,
    harness: &str,
    command: &str,
) -> guard_contracts::PreToolResultV1 {
    let controls = github_controls("default");
    evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &json!({"tool_name":"bash", "tool_input":{"command":command}}),
        Some(&controls),
        None,
        home.to_str(),
        cwd.to_str(),
    )
}

const READS: &[&str] = &[
    "cd docs && git -C .. log --oneline -3",
    "cd docs && git -C .. status --short",
    "cd docs && git -C .. diff --stat",
    "cd docs && git -C .. ls-files src",
    "cd docs && git -C .. show HEAD:README.md",
    "cd docs && git -C .. grep -n fixture",
    "cd docs && git -C .. rev-parse HEAD",
    "cd docs && git -C .. branch --show-current",
    "cd docs && git -C ../src log --oneline -3",
    "cd docs && git -C ../../api log --oneline -3",
    "cd docs && git -C guide log --oneline -3",
    "cd docs && git -C . log --oneline -3",
    "cd docs; git -C . log --oneline -3",
    "cd docs/guide && git -C ../.. log --oneline -3",
    "cd docs && ls && git -C .. log --oneline -3 | head -2",
    "cd docs && git -C '..' log --oneline -3 && git -C ../src status --short",
    "cd docs && git --no-pager -C .. log --oneline -3",
    "cd ../api && git -C ../app log --oneline -3",
    "cd ../api && git -C docs log --oneline -3",
    "(cd docs && git -C .. log --oneline -3)",
];

#[test]
fn a_route_is_read_from_the_directory_the_cd_entered() {
    let (home, app, _cleanup) = checkouts("allow");
    for harness in ["omp", "zcode", "codex", "claude-code"] {
        for command in READS {
            let result = decide(&home, &app, harness, command);
            assert_eq!(
                result.decision, "allow",
                "{harness}: {command}: {}",
                result.reason_code
            );
        }
    }
}

#[test]
fn a_route_that_names_nothing_when_the_cd_failed_is_read_where_it_lands() {
    let (home, app, _cleanup) = checkouts("absent");
    for harness in ["omp", "zcode", "codex", "claude-code"] {
        for command in [
            "cd docs; git -C ../src log --oneline -1",
            "cd docs && git -C ../src log --oneline -1; git -C ../src status --short",
            "cd docs && echo history; git -C ../src log --oneline -2",
            "cd docs; git -C ../src diff --stat",
            "cd docs; git -C ../src diff --cached main.txt",
            "cd docs && for f in main.txt; do git -C ../src log --oneline -1 -- \"$f\"; done",
        ] {
            let result = decide(&home, &app, harness, command);
            assert!(
                // The Windows step reader does not follow every such list, and
                // one it cannot read asks.
                fixture::runs_git_steps(&result)
                    || (cfg!(windows) && result.minimum_action == "review"),
                "{harness}: {command}: {}",
                result.reason_code
            );
        }
    }
    // The same route read where the failed `cd` left the shell reaches a
    // folder that does exist, so that repository has to prove itself too.
    let beside = app.parent().unwrap().join("src");
    std::fs::create_dir_all(&beside).unwrap();
    git(&beside, &home, &["init", "--quiet"]);
    git(
        &beside,
        &home,
        &["config", "core.fsmonitor", "./synthetic-never-execute"],
    );
    let result = decide(&home, &app, "omp", "cd docs; git -C ../src status --short");
    assert_ne!(result.decision, "allow");
}

#[test]
fn an_absent_route_does_not_cover_a_step_that_fills_it() {
    let (home, app, _cleanup) = checkouts("filled");
    for command in [
        "cd docs; cp -R ../../api ../src2; git -C ../src2 status --short",
        "cd docs; git clone ../../api ../src2; git -C ../src2 status --short",
        "cd docs; git -C ../src reset --hard HEAD~1",
    ] {
        let result = decide(&home, &app, "omp", command);
        assert_ne!(result.decision, "allow", "{command}");
    }
}

#[test]
fn a_staged_file_is_looked_up_where_the_diff_runs() {
    let (home, app, _cleanup) = checkouts("staged");
    let api = app.parent().unwrap().join("api");
    std::fs::write(api.join("docs/there.md"), "fixture\n").unwrap();
    std::fs::write(app.join("docs/here.md"), "fixture\n").unwrap();
    for command in [
        "cd ../api && git -C docs diff --cached there.md",
        "cd ../api && git diff --cached docs/there.md",
        "cd docs && git -C ../../api/docs diff --cached there.md",
    ] {
        let result = decide(&home, &app, "omp", command);
        assert_eq!(
            result.decision, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
    // Nothing by that name is where Git runs, so it may name a revision.
    for command in [
        "cd ../api && git -C docs diff --cached here.md",
        "cd ../api && git diff --cached docs/here.md",
    ] {
        let result = decide(&home, &app, "omp", command);
        assert_ne!(result.decision, "allow", "{command}");
    }
}

#[test]
fn a_child_folder_is_read_from_inside_the_project() {
    // The session itself starts in `docs`, so no `.git` sits between it and
    // the folder `-C` names.
    let (home, app, _cleanup) = checkouts("inside");
    for command in [
        "git -C guide log --oneline -3",
        "git -C . status --short",
        "git -C guide diff --stat",
        "cd guide && git -C . log --oneline -3",
    ] {
        let result = decide(&home, &app.join("docs"), "omp", command);
        assert_eq!(
            result.decision, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
    git(
        &app,
        &home,
        &["config", "core.fsmonitor", "./synthetic-never-execute"],
    );
    let result = decide(
        &home,
        &app.join("docs"),
        "omp",
        "git -C guide status --short",
    );
    assert_ne!(result.decision, "allow");
}

#[test]
fn a_helper_in_the_project_the_route_reaches_is_still_reviewed() {
    let (home, app, _cleanup) = checkouts("helper");
    git(
        &app.parent().unwrap().join("api"),
        &home,
        &["config", "core.fsmonitor", "./synthetic-never-execute"],
    );
    for command in [
        "cd docs && git -C ../../api status --short",
        "cd docs; git -C ../../api status --short",
        "(cd docs && git -C ../../api status --short)",
    ] {
        let result = decide(&home, &app, "omp", command);
        assert_ne!(result.decision, "allow", "{command}");
    }
}

#[test]
fn a_write_behind_the_route_keeps_its_review() {
    let (home, app, _cleanup) = checkouts("write");
    for command in [
        "cd docs && git -C .. reset --hard HEAD~1",
        "cd docs && git -C .. clean -fdx",
        "cd docs && git -C .. branch -D topic",
        "cd docs && git -C .. log -1 && git -C .. checkout -- .",
    ] {
        let result = decide(&home, &app, "omp", command);
        assert_ne!(result.decision, "allow", "{command}");
    }
}
