#![cfg(unix)]

//! `git worktree add <path> <ref> && cat <path>/README.md`: reading files of
//! the checkout the same command creates, by path or after entering it.

use crate::git_helper_fixture as fixture;
use fixture::{evaluate_pre_tool_envelope_with_context, FixtureCleanup};
use serde_json::json;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

fn evaluate(home: &Path, cwd: &Path, command: &str) -> guard_contracts::PreToolResultV1 {
    evaluate_pre_tool_envelope_with_context(
        "omp",
        "PreToolUse",
        &json!({"tool_name":"bash", "tool_input":{"command":command}}),
        Some(&fixture::github_controls("default")),
        None,
        home.to_str(),
        cwd.to_str(),
    )
}

fn directory(path: &Path) {
    std::fs::create_dir_all(path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn git(home: &Path, repository: &Path, arguments: &[&str]) {
    assert!(std::process::Command::new("git")
        .arg("-C")
        .arg(repository)
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_COMMON_DIR")
        .args(arguments)
        .status()
        .unwrap()
        .success());
}

/// `org/app` below a fresh home: tracked `README.md`, `package.json`,
/// `docs/guide.md`, `.env`, a tracked link `linked -> docs`, a tracked link
/// `outside.txt` to a file outside the repository, and a `docs/shortcut` link
/// inside `docs`.
fn repository(name: &str) -> (FixtureCleanup, PathBuf, PathBuf) {
    let unique = format!(
        "{}-{}",
        std::process::id(),
        crate::unique_nanos::unique_nanos()
    );
    let root = std::fs::canonicalize("/tmp")
        .unwrap()
        .join(format!("guard-worktree-reads-{name}-{unique}"));
    let cleanup = FixtureCleanup(root.clone());
    let home = root.join("home");
    let repository = home.join("org/app");
    for path in [&root, &home, &repository, &home.join("org/outside")] {
        directory(path);
    }
    git(
        &home,
        &repository,
        &["init", "--quiet", "--initial-branch=main"],
    );
    git(
        &home,
        &repository,
        &["config", "user.name", "Guard Fixture"],
    );
    git(
        &home,
        &repository,
        &["config", "user.email", "guard-fixture@example.invalid"],
    );
    directory(&repository.join("docs"));
    std::fs::write(repository.join("README.md"), "# App\n").unwrap();
    std::fs::write(repository.join("package.json"), "{\"name\":\"app\"}\n").unwrap();
    std::fs::write(repository.join("docs/guide.md"), "retry once\n").unwrap();
    std::fs::write(repository.join(".env"), "MODE=dev\n").unwrap();
    std::fs::write(home.join("org/outside/notes.txt"), "outside\n").unwrap();
    std::os::unix::fs::symlink("docs", repository.join("linked")).unwrap();
    std::os::unix::fs::symlink("../outside/notes.txt", repository.join("outside.txt")).unwrap();
    git(&home, &repository, &["add", "."]);
    git(&home, &repository, &["commit", "--quiet", "-m", "fixture"]);
    git(
        &home,
        &repository,
        &["update-ref", "refs/remotes/origin/main", "HEAD"],
    );
    (cleanup, home, repository)
}

fn assert_allowed(home: &Path, cwd: &Path, command: &str) {
    let result = evaluate(home, cwd, command);
    assert_eq!(
        result.minimum_action, "allow",
        "{command}: {}",
        result.reason_code
    );
}

fn assert_reviewed(home: &Path, cwd: &Path, command: &str) {
    let result = evaluate(home, cwd, command);
    assert_ne!(result.minimum_action, "allow", "{command}");
}

/// Reads of tracked files and directories of the new checkout, by path or
/// after entering it, with the add's report trimmed or not.
#[test]
fn reads_of_the_new_checkout_are_allowed() {
    let (_cleanup, home, repository) = repository("allowed");
    let checkout = home.join("org/app-x");
    let checkout = checkout.display();
    for add in [
        "git worktree add ../app-x -b br-x origin/main".to_owned(),
        "git worktree add -q -b br-x ../app-x origin/main 2>&1 | tail -2".to_owned(),
        format!("git worktree add {checkout} -b br-x origin/main"),
    ] {
        for tail in [
            "&& sed -n 1,60p ../app-x/README.md".to_owned(),
            "&& cat ../app-x/package.json".to_owned(),
            "&& grep -rn retry ../app-x/docs".to_owned(),
            "&& head -5 ../app-x/docs/guide.md".to_owned(),
            "&& wc -l ../app-x/README.md ../app-x/docs/guide.md".to_owned(),
            "&& ls ../app-x/docs".to_owned(),
            "; ls ../app-x | head -3".to_owned(),
            "; cat ../app-x/README.md".to_owned(),
            format!("&& cat {checkout}/README.md && grep -n retry {checkout}/docs/guide.md"),
            "&& cat ../app-x/README.md 2>&1 | head -20".to_owned(),
            "&& cd ../app-x && cat package.json".to_owned(),
            "&& cd ../app-x && ls && sed -n 1,5p README.md".to_owned(),
            "&& cd ../app-x && grep -rn retry docs | head -20".to_owned(),
            "&& cd ../app-x && git log --oneline -1 && cat ./docs/guide.md".to_owned(),
        ] {
            assert_allowed(&home, &repository, &format!("{add} {tail}"));
        }
    }
}

/// Tracked names with accents or other scripts beside the files read cannot
/// fold into an ASCII name on any filesystem, so the read stays proven. A
/// name that only differs by a character some filesystems ignore could, and
/// keeps the review.
#[test]
fn non_ascii_neighbours_of_the_read_files() {
    let (_cleanup, home, repository) = repository("unicode");
    std::fs::write(repository.join("docs/caf\u{e9}.md"), "menu\n").unwrap();
    std::fs::write(repository.join("\u{65e5}\u{672c}.md"), "notes\n").unwrap();
    git(&home, &repository, &["add", "."]);
    git(&home, &repository, &["commit", "--quiet", "-m", "names"]);
    for command in [
        "git worktree add ../app-x -b br-x HEAD 2>&1 | tail -1; wc -l ../app-x/README.md ../app-x/docs/guide.md",
        "git worktree add ../app-x -b br-x HEAD && ls ../app-x/docs && head -5 ../app-x/docs/guide.md",
        "git worktree add ../app-x -b br-x HEAD && cd ../app-x && cat README.md docs/guide.md",
    ] {
        assert_allowed(&home, &repository, command);
    }
    std::fs::write(repository.join("docs/gui\u{200d}de.md"), "joined\n").unwrap();
    git(&home, &repository, &["add", "."]);
    git(&home, &repository, &["commit", "--quiet", "-m", "joiner"]);
    assert_reviewed(
        &home,
        &repository,
        "git worktree add ../app-x -b br-x HEAD && head -5 ../app-x/docs/guide.md",
    );
}

/// A sensitive name, a tracked link on the way, a name the commit does not
/// track, a path that leaves the checkout, a dereferencing search, an
/// in-place edit, a redirect or another program keeps its review.
#[test]
fn other_reads_after_a_worktree_add_stay_reviewed() {
    let (_cleanup, home, repository) = repository("reviewed");
    directory(&home.join(".ssh"));
    std::fs::write(home.join(".ssh/id_ed25519"), "key\n").unwrap();
    let outside = home.join(".ssh/id_ed25519");
    let outside = outside.display();
    let add = "git worktree add -b br-x ../app-x origin/main";
    for tail in [
        "&& cat ../app-x/.env".to_owned(),
        "&& cat ../app-x/linked/guide.md".to_owned(),
        "&& cat ../app-x/outside.txt".to_owned(),
        "&& cat ../app-x/missing.md".to_owned(),
        "&& cat ../app-x/../app/.env".to_owned(),
        "&& grep -R retry ../app-x/docs".to_owned(),
        "&& sed -i 1d ../app-x/README.md".to_owned(),
        "&& cat ../app-x/README.md > ../app-x/copy.md".to_owned(),
        "&& rg --pre cat retry ../app-x/docs".to_owned(),
        "&& cp ../app-x/README.md ../app-x/copy.md".to_owned(),
        format!("&& cat ../app-x/README.md {outside}"),
        "|| cat ../app-x/README.md".to_owned(),
        "&& cd ../app-x && cat .env".to_owned(),
        "&& cd ../app-x && cat linked/guide.md".to_owned(),
        "&& cd ../app-x && cat ../app/.env".to_owned(),
        "&& cd ../app-x && cat outside.txt".to_owned(),
    ] {
        assert_reviewed(&home, &repository, &format!("{add} {tail}"));
    }
}

/// The screens read the working-tree copy, so a read passes only when that
/// copy holds what the checkout will: another branch's version of a file, a
/// file edited or deleted since the commit, and a tracked file a search walks
/// into keep the review. A grep pattern that spells a tracked file is still
/// screened as a pattern.
#[test]
fn reads_whose_checkout_contents_differ_stay_reviewed() {
    let (_cleanup, home, repository) = repository("contents");
    directory(&repository.join(".cargo"));
    std::fs::write(repository.join(".cargo/config.toml"), "[build]\njobs = 2\n").unwrap();
    std::fs::write(repository.join("docs/.env"), "NOTE=README.md\n").unwrap();
    git(&home, &repository, &["add", "."]);
    git(&home, &repository, &["commit", "--quiet", "-m", "settings"]);
    git(&home, &repository, &["checkout", "--quiet", "-b", "other"]);
    std::fs::write(
        repository.join(".cargo/config.toml"),
        "[registry]\ntoken = \"fixture-registry-key\"\n",
    )
    .unwrap();
    git(
        &home,
        &repository,
        &["commit", "--quiet", "-am", "registry"],
    );
    git(&home, &repository, &["checkout", "--quiet", "main"]);
    let add = "git worktree add -b br-x ../app-x";
    for tail in [
        "other && cat ../app-x/.cargo/config.toml",
        "other && cd ../app-x && grep -rn jobs .cargo",
        "main && cd ../app-x && grep -rn README.md docs",
        "main && cd ../app-x && grep -n -e README.md -r docs",
    ] {
        assert_reviewed(&home, &repository, &format!("{add} {tail}"));
    }
    std::fs::write(repository.join("README.md"), "# App, edited\n").unwrap();
    std::fs::remove_file(repository.join("docs/.env")).unwrap();
    for tail in [
        "main && cat ../app-x/README.md",
        "main && cd ../app-x && grep -rn NOTE docs",
    ] {
        assert_reviewed(&home, &repository, &format!("{add} {tail}"));
    }
}

/// A failed add and failed cd must not let a read fall back to a different
/// directory from the repository root whose tracked contents were screened.
#[test]
fn failed_cd_from_subdirectory_stays_reviewed() {
    let (_cleanup, home, repository) = repository("failed-cd");
    let subdirectory = repository.join("docs");
    std::fs::write(subdirectory.join("README.md"), "different fixture bytes\n").unwrap();
    assert_reviewed(
        &home,
        &subdirectory,
        "git worktree add -b br-x ../../app-x main ; cd ../../app-x ; cat README.md",
    );
}

/// A file whose name starts with `-` is still a path after `--`, and is
/// proven like any other tracked file.
#[test]
fn dash_named_files_after_end_of_options_are_read_as_paths() {
    let (_cleanup, home, repository) = repository("dash");
    std::fs::write(repository.join("-notes.md"), "notes\n").unwrap();
    git(&home, &repository, &["add", "--", "-notes.md"]);
    git(&home, &repository, &["commit", "--quiet", "-m", "notes"]);
    let add = "git worktree add -b br-x ../app-x main";
    assert_allowed(
        &home,
        &repository,
        &format!("{add} && cd ../app-x && cat -- -notes.md"),
    );
    assert_reviewed(
        &home,
        &repository,
        &format!("{add} && cd ../app-x && cat -- -missing.md"),
    );
}

/// A checkout that converts line endings, expands `ident` or re-encodes a
/// file writes other bytes than the blob the screens judged, so its reads
/// keep the review.
#[test]
fn checkouts_that_rewrite_files_keep_the_review() {
    let read = "git worktree add -b br-x ../app-x main && cat ../app-x/README.md";
    for attributes in [
        "README.md eol=crlf\n",
        "README.md ident\n",
        "*.md working-tree-encoding=ISO-8859-1\n",
        "*.md CRLF\n",
    ] {
        let (_cleanup, home, repository) = repository("rewrite");
        std::fs::write(repository.join(".gitattributes"), attributes).unwrap();
        git(&home, &repository, &["add", ".gitattributes"]);
        git(
            &home,
            &repository,
            &["commit", "--quiet", "-m", "attributes"],
        );
        assert_reviewed(&home, &repository, read);
    }
    let (_cleanup, home, repository) = repository("autocrlf");
    assert_allowed(&home, &repository, read);
    git(&home, &repository, &["config", "core.autocrlf", "true"]);
    assert_reviewed(&home, &repository, read);
    git(&home, &repository, &["config", "core.autocrlf", "input"]);
    assert_allowed(&home, &repository, read);
    std::fs::write(repository.join(".gitattributes"), "*.md text\n").unwrap();
    git(&home, &repository, &["add", ".gitattributes"]);
    git(&home, &repository, &["commit", "--quiet", "-m", "text"]);
    git(&home, &repository, &["config", "core.eol", "crlf"]);
    assert_reviewed(&home, &repository, read);
    git(&home, &repository, &["config", "core.eol", "lf"]);
    assert_allowed(&home, &repository, read);
}
