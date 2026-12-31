#![cfg(unix)]

use super::IgnoreProbe;
use crate::pretool::PathContext;
use std::path::Path;

fn git(repo: &Path, arguments: &[&str]) {
    assert!(std::process::Command::new("git")
        .current_dir(repo)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("HOME", repo.parent().unwrap().join("home"))
        .args(arguments)
        .status()
        .unwrap()
        .success());
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

/// A cache that ignores its own contents holds nothing Git keeps, though
/// `check-ignore` does not name the folder: the rule sits inside it.
#[test]
fn a_folder_that_ignores_its_own_contents_holds_no_work() {
    let fixture = tempfile::TempDir::new().unwrap();
    let (home, repo) = (fixture.path().join("home"), fixture.path().join("repo"));
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "--quiet"]);
    let (home, repo) = (home.canonicalize().unwrap(), repo.canonicalize().unwrap());
    write(&repo.join(".gitignore"), "dist/\n");
    write(&repo.join("dist/out.js"), "1");
    write(&repo.join("src/a.ts"), "1");
    let cache = repo.join(".pytest_cache");
    write(
        &cache.join(".gitignore"),
        "# Created by pytest automatically.\n*\n",
    );
    write(&cache.join("v/cache/lastfailed"), "{}");
    write(&repo.join("scratch/notes.md"), "draft");
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap(),
        environment_names: vec!["GIT_CONFIG_NOSYSTEM".into()],
        environment_digest: "0".repeat(64),
        home: home.to_str().map(str::to_owned),
        git_config_no_system: true,
        ..Default::default()
    };
    let context = PathContext {
        home_dir: home.to_str(),
        cwd: repo.to_str(),
        ..Default::default()
    };
    let ignores = |operand: &str| IgnoreProbe::new(context, Some(&environment)).ignores(operand);
    assert!(ignores("dist"));
    assert!(ignores(".pytest_cache"));
    assert!(ignores(".pytest_cache/v"));
    // Untracked work, and a tree Git tracks.
    assert!(!ignores("scratch"));
    assert!(!ignores("src"));
    // A file the cache's own rules leave visible is work.
    write(&cache.join(".gitignore"), "*\n!notes.md\n");
    write(&cache.join("notes.md"), "draft");
    assert!(!ignores(".pytest_cache"));
    // So is a file added with `--force` beneath the ignore rule.
    write(&cache.join(".gitignore"), "*\n");
    assert!(ignores(".pytest_cache"));
    git(&repo, &["add", "--force", ".pytest_cache/notes.md"]);
    assert!(!ignores(".pytest_cache"));
    // Git lists nothing it never looks into: its own directory, a nested
    // repository, or a folder without a self-ignoring rule.
    assert!(!ignores(".git"));
    assert!(!ignores(".git/objects"));
    let nested = repo.join("nested");
    std::fs::create_dir_all(&nested).unwrap();
    git(&nested, &["init", "--quiet"]);
    write(&nested.join("y/z.txt"), "work");
    assert!(!ignores("nested"));
    assert!(!ignores("nested/y"));
    assert!(!ignores("nested/.git"));
    // A nested repository's own self-ignoring cache is not this workspace's.
    write(&nested.join(".pytest_cache/.gitignore"), "*\n");
    write(&nested.join(".pytest_cache/v/x"), "1");
    assert!(!ignores("nested/.pytest_cache"));
}

/// Go's build cache, placed in the project when `$HOME` is read-only, is
/// regenerated output; a file Git tracks inside it is still work.
#[test]
fn an_untracked_go_build_cache_holds_no_work() {
    let fixture = tempfile::TempDir::new().unwrap();
    let (home, repo) = (fixture.path().join("home"), fixture.path().join("repo"));
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "--quiet"]);
    let (home, repo) = (home.canonicalize().unwrap(), repo.canonicalize().unwrap());
    let cache = repo.join(".gocache");
    write(&cache.join("README"), super::go_cache::GO_CACHE_README);
    write(&cache.join("trim.txt"), "1765790000");
    let entry = cache.join("ec").join(format!("ec{}-a", "b9".repeat(31)));
    write(&entry, "x");
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap(),
        environment_names: vec!["GIT_CONFIG_NOSYSTEM".into()],
        environment_digest: "0".repeat(64),
        home: home.to_str().map(str::to_owned),
        git_config_no_system: true,
        ..Default::default()
    };
    let context = PathContext {
        home_dir: home.to_str(),
        cwd: repo.to_str(),
        ..Default::default()
    };
    let ignores =
        |operand: &str| IgnoreProbe::for_removal(context, Some(&environment)).ignores(operand);
    assert!(ignores(".gocache"));
    // Only a removal reads the layout; a copy into the cache keeps the review.
    assert!(!IgnoreProbe::new(context, Some(&environment)).ignores(".gocache"));
    git(&repo, &["add", "--force", ".gocache/trim.txt"]);
    assert!(!ignores(".gocache"));
}

/// A tracked file renamed only in its letters' case is listed under its old
/// name, and on a disk that ignores case both names open the same file.
#[cfg(target_os = "macos")]
#[test]
fn a_tracked_file_is_found_under_a_name_in_another_case() {
    let fixture = tempfile::TempDir::new().unwrap();
    let (home, repo) = (fixture.path().join("home"), fixture.path().join("repo"));
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&repo).unwrap();
    let (home, repo) = (home.canonicalize().unwrap(), repo.canonicalize().unwrap());
    git(&repo, &["init", "--quiet"]);
    write(&repo.join(".gitignore"), "*.log\n");
    write(&repo.join("Kept.log"), "work");
    write(&repo.join("free.log"), "output");
    git(&repo, &["add", "--force", "Kept.log"]);
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap(),
        environment_names: vec!["GIT_CONFIG_NOSYSTEM".into()],
        environment_digest: "0".repeat(64),
        home: home.to_str().map(str::to_owned),
        git_config_no_system: true,
        ..Default::default()
    };
    let ignores = |operand: &str| {
        let context = PathContext {
            home_dir: home.to_str(),
            cwd: repo.to_str(),
            ..PathContext::default()
        };
        IgnoreProbe::new(context, Some(&environment)).ignores(operand)
    };
    assert!(ignores("free.log"));
    assert!(!ignores("Kept.log"));
    assert!(!ignores("kept.log"));
}
