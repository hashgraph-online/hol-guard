#![cfg(unix)]

use super::super::ignore_probe::IgnoreProbe;
use super::{lose_work, search::CHECKOUTS};
use crate::pretool::PathContext;
use std::path::PathBuf;

struct Bench {
    _fixture: tempfile::TempDir,
    home: PathBuf,
    repo: PathBuf,
}

impl Bench {
    /// A project that ignores `build/`.
    fn new() -> Self {
        let fixture = tempfile::TempDir::new().unwrap();
        let base = fixture.path().canonicalize().unwrap();
        let bench = Self {
            home: base.join("home"),
            repo: base.join("repo"),
            _fixture: fixture,
        };
        std::fs::create_dir_all(&bench.home).unwrap();
        bench.put(".gitignore", "build/\n");
        bench.put("build/out.js", "1");
        bench.git("", &["init", "--quiet"]);
        bench
    }

    fn put(&self, file: &str, text: &str) {
        let path = self.repo.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn git(&self, folder: &str, arguments: &[impl AsRef<std::ffi::OsStr>]) {
        let identity = ["-c", "user.name=a", "-c", "user.email=a@example.com"];
        assert!(std::process::Command::new("git")
            .current_dir(self.repo.join(folder))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.home.join("none"))
            .env("HOME", &self.home)
            .args(identity)
            .args(["-c", "commit.gpgsign=false"])
            .args(arguments)
            .status()
            .unwrap()
            .success());
    }

    /// A checkout with one commit.
    fn checkout(&self, folder: &str) {
        self.put(&format!("{folder}/kept.txt"), "1");
        self.git(folder, &["init", "--quiet"]);
        self.git(folder, &["add", "kept.txt"]);
        self.git(folder, &["commit", "--quiet", "-m", "one"]);
    }

    /// A clean clone of a checkout kept outside the project.
    fn clone(&self, folder: &str) {
        if !self.repo.join("../source").exists() {
            self.checkout("../source");
        }
        let target = self.repo.join(folder);
        let source = self.repo.join("../source");
        let words = ["clone", "--quiet"];
        let paths = [source.to_str().unwrap(), target.to_str().unwrap()];
        self.git("", &[&words[..], &paths[..]].concat());
    }

    fn asks(&self, folder: &str) -> bool {
        self.asks_with(folder, &std::env::var("PATH").unwrap())
    }

    fn asks_with(&self, folder: &str, path: &str) -> bool {
        let environment = guard_contracts::GuardExecutionEnvironmentV1 {
            path: path.to_owned(),
            environment_names: vec!["GIT_CONFIG_NOSYSTEM".into()],
            environment_digest: "0".repeat(64),
            home: self.home.to_str().map(str::to_owned),
            git_config_no_system: true,
            ..Default::default()
        };
        let context = PathContext {
            home_dir: self.home.to_str(),
            cwd: self.repo.to_str(),
            ..Default::default()
        };
        let mut ignore = IgnoreProbe::new(context, Some(&environment));
        assert!(ignore.ignores(folder), "{folder}");
        lose_work(&self.repo.join(folder), &self.repo, &mut ignore)
    }
}

/// Build output, and clones a package manager keeps in it, come back with the
/// next build.
#[test]
fn a_folder_of_output_and_clean_clones_holds_no_work() {
    let bench = Bench::new();
    assert!(!bench.asks("build"));
    bench.clone("build/checkouts/one");
    bench.clone("build/checkouts/two");
    bench.git("build/checkouts/two", &["checkout", "--quiet", "--detach"]);
    assert!(!bench.asks("build"));
    assert!(!bench.asks("build/checkouts/one"));
    // A repository nothing was put in yet.
    std::fs::create_dir_all(bench.repo.join("build/empty")).unwrap();
    bench.git("build/empty", &["init", "--quiet"]);
    assert!(!bench.asks("build"));
    // A dependency fetched by commit has no branch of its remote.
    let source = bench.repo.join("../source");
    std::fs::create_dir_all(bench.repo.join("build/fetched")).unwrap();
    bench.git("build/fetched", &["init", "--quiet"]);
    let fetch = ["fetch", "--quiet", source.to_str().unwrap(), "HEAD"];
    bench.git("build/fetched", &fetch);
    bench.git("build/fetched", &["checkout", "--quiet", "FETCH_HEAD"]);
    assert!(!bench.asks("build"));
}

#[test]
fn a_checkout_with_work_of_its_own_is_asked_about() {
    // Commits that were never pushed anywhere.
    let bench = Bench::new();
    bench.checkout("build/inner");
    assert!(bench.asks("build"));
    assert!(bench.asks("build/inner"));

    for (name, change) in [
        ("edited", &["build/inner/kept.txt"][..]),
        ("new", &["build/inner/draft.txt"]),
    ] {
        let bench = Bench::new();
        bench.clone("build/inner");
        assert!(!bench.asks("build"), "{name}");
        bench.put(change[0], "changed");
        assert!(bench.asks("build"), "{name}");
    }

    let bench = Bench::new();
    bench.clone("build/inner");
    bench.put("build/inner/kept.txt", "changed");
    bench.git("build/inner", &["stash", "--quiet"]);
    assert!(bench.asks("build"));

    // A commit on no branch.
    let bench = Bench::new();
    bench.clone("build/inner");
    bench.git("build/inner", &["checkout", "--quiet", "--detach"]);
    bench.put("build/inner/kept.txt", "changed");
    bench.git("build/inner", &["commit", "--quiet", "-am", "two"]);
    assert!(bench.asks("build"));

    // A commit that only the log, or a ref beside the branches, still names.
    for keep in [None, Some("refs/kept/two")] {
        let bench = Bench::new();
        bench.clone("build/inner");
        bench.put("build/inner/kept.txt", "changed");
        bench.git("build/inner", &["commit", "--quiet", "-am", "two"]);
        if let Some(name) = keep {
            bench.git("build/inner", &["update-ref", name, "HEAD"]);
        }
        bench.git("build/inner", &["reset", "--quiet", "--hard", "HEAD~1"]);
        if keep.is_some() {
            bench.git(
                "build/inner",
                &["reflog", "expire", "--expire=all", "--all"],
            );
        }
        assert!(bench.asks("build"), "{keep:?}");
    }
}

/// A linked worktree leaves its branches with the repository it belongs to.
#[test]
fn a_linked_worktree_loses_only_what_no_branch_holds() {
    let bench = Bench::new();
    bench.checkout("../main");
    let tree = bench.repo.join("build/tree");
    let tree = tree.to_str().unwrap();
    bench.git(
        "../main",
        &["worktree", "add", "--quiet", "-b", "side", tree],
    );
    bench.put("build/tree/kept.txt", "changed");
    assert!(bench.asks("build"));
    bench.git("build/tree", &["commit", "--quiet", "-am", "two"]);
    assert!(!bench.asks("build"));
    bench.git("build/tree", &["checkout", "--quiet", "--detach"]);
    bench.put("build/tree/kept.txt", "again");
    bench.git("build/tree", &["commit", "--quiet", "-am", "three"]);
    assert!(bench.asks("build"));
}

/// A checkout that another one ignores is still found.
#[test]
fn a_checkout_inside_a_clean_clone_is_asked_about() {
    let bench = Bench::new();
    bench.clone("build/inner");
    bench.put("build/inner/.git/info/exclude", "deps/\n");
    bench.clone("build/inner/deps/one");
    assert!(!bench.asks("build"));
    bench.put("build/inner/deps/one/kept.txt", "changed");
    assert!(bench.asks("build"));
}

/// The project's Git ignores a folder of the inner checkout too, so that
/// checkout is asked whether it is work.
#[test]
fn a_part_of_an_inner_checkout_is_its_own_gits_to_judge() {
    let bench = Bench::new();
    bench.clone("build/inner");
    bench.put("build/inner/src/a.txt", "draft");
    bench.put("build/inner/dist/a.js", "1");
    bench.put("build/inner/.gitignore", "dist/\n");
    assert!(bench.asks("build/inner/src"));
    assert!(bench.asks("build/inner/.git"));
    assert!(!bench.asks("build/inner/dist"));
    // Added by force, so it is work.
    bench.git("build/inner", &["add", "--force", "dist/a.js"]);
    assert!(bench.asks("build/inner/dist"));
}

/// A checkout under a link is not in the folder: the removal takes the link.
#[cfg(unix)]
#[test]
fn a_link_to_a_checkout_is_not_followed() {
    let bench = Bench::new();
    bench.checkout("../elsewhere");
    let link = bench.repo.join("build/link");
    std::os::unix::fs::symlink("../../elsewhere", link).unwrap();
    assert!(!bench.asks("build"));
}

#[test]
fn a_folder_that_became_a_link_is_only_a_link() {
    let bench = Bench::new();
    bench.checkout("../elsewhere");
    std::fs::remove_dir_all(bench.repo.join("build")).unwrap();
    bench.put(".gitignore", "build\n");
    std::os::unix::fs::symlink("../elsewhere", bench.repo.join("build")).unwrap();
    assert!(!bench.asks("build"));
}

/// A repository kept beside its checkout, in the folder that goes, takes its
/// branches along.
#[test]
fn a_repository_kept_in_the_removed_folder_goes_with_it() {
    let bench = Bench::new();
    bench.put("build/tree/kept.txt", "1");
    bench.git(
        "build/tree",
        &["init", "--quiet", "--separate-git-dir", "../store"],
    );
    bench.git("build/tree", &["add", "kept.txt"]);
    bench.git("build/tree", &["commit", "--quiet", "-m", "one"]);
    assert!(bench.asks("build"));
}

/// A clone of one release names its source alone, so that has to stay.
#[test]
fn a_release_cloned_from_the_removed_folder_goes_with_it() {
    let bench = Bench::new();
    bench.checkout("../source");
    bench.git("../source", &["tag", "v1"]);
    let mirror = bench.repo.join("build/source.git");
    let copy = ["clone", "--quiet", "--bare", "../source"];
    bench.git("", &[&copy[..], &[mirror.to_str().unwrap()]].concat());
    let source = format!("file://{}", mirror.display());
    let clone = ["clone", "--quiet", "--depth", "1", "--branch", "v1"];
    bench.git(
        "",
        &[&clone[..], &[source.as_str(), "build/release"]].concat(),
    );
    assert!(bench.asks("build"));
    assert!(!bench.asks("build/release"));
    std::fs::rename(&mirror, bench.repo.join("moved.git")).unwrap();
    assert!(bench.asks("build/release"));
}

#[test]
fn more_checkouts_than_are_asked_keep_the_review() {
    let bench = Bench::new();
    for number in 0..CHECKOUTS {
        bench.clone(&format!("build/checkouts/{number}"));
    }
    assert!(!bench.asks("build"));
    bench.clone("build/checkouts/more");
    assert!(bench.asks("build"));
}

/// A tag is no proof that a commit is anywhere else. The one a clone was made
/// from is, as its log says.
#[test]
fn a_tag_of_its_own_does_not_keep_a_commit() {
    let bench = Bench::new();
    bench.clone("build/inner");
    bench.put("build/inner/kept.txt", "changed");
    bench.git("build/inner", &["commit", "--quiet", "-am", "two"]);
    bench.git("build/inner", &["tag", "mine"]);
    assert!(bench.asks("build"));

    let bench = Bench::new();
    bench.checkout("build/inner");
    bench.git("build/inner", &["tag", "mine"]);
    bench.git("build/inner", &["checkout", "--quiet", "--detach"]);
    bench.git("build/inner", &["branch", "--quiet", "-D", "@{-1}"]);
    assert!(bench.asks("build"));

    let bench = Bench::new();
    bench.checkout("../source");
    bench.git("../source", &["tag", "v1"]);
    let source = format!("file://{}", bench.repo.join("../source").display());
    let clone = ["clone", "--quiet", "--depth", "1", "--branch", "v1"];
    bench.git(
        "",
        &[&clone[..], &[source.as_str(), "build/release"]].concat(),
    );
    assert!(!bench.asks("build"));

    // A commit made after that is only here, tagged or not.
    for logged in [true, false] {
        let bench = Bench::new();
        bench.clone("build/inner");
        bench.git("build/inner", &["checkout", "--quiet", "--detach"]);
        bench.put("build/inner/kept.txt", "changed");
        bench.git("build/inner", &["commit", "--quiet", "-am", "two"]);
        bench.git("build/inner", &["tag", "mine"]);
        if !logged {
            std::fs::remove_dir_all(bench.repo.join("build/inner/.git/logs")).unwrap();
        }
        assert!(bench.asks("build"), "{logged}");
    }
}

/// Status says nothing about a file the index marks as unchanged or absent.
#[test]
fn an_edit_the_index_hides_is_asked_about() {
    for mark in ["--assume-unchanged", "--skip-worktree"] {
        let bench = Bench::new();
        bench.clone("build/inner");
        bench.git("build/inner", &["update-index", mark, "kept.txt"]);
        bench.put("build/inner/kept.txt", "changed");
        assert!(bench.asks("build"), "{mark}");
    }
    // A sparse checkout leaves the file out, so there is nothing to lose.
    let bench = Bench::new();
    bench.clone("build/inner");
    bench.git(
        "build/inner",
        &["update-index", "--skip-worktree", "kept.txt"],
    );
    std::fs::remove_file(bench.repo.join("build/inner/kept.txt")).unwrap();
    assert!(!bench.asks("build"));
}

#[test]
fn an_operation_that_waits_is_asked_about() {
    for waiting in super::PAUSED {
        let bench = Bench::new();
        bench.clone("build/inner");
        bench.put(&format!("build/inner/.git/{waiting}"), "");
        assert!(bench.asks("build"), "{waiting}");
    }
}

/// Every branch a fetch without a remote brought in is somewhere else too.
#[test]
fn every_fetched_commit_counts_as_kept_elsewhere() {
    let bench = Bench::new();
    bench.checkout("../source");
    bench.git("../source", &["checkout", "--quiet", "-b", "side"]);
    bench.put("../source/kept.txt", "2");
    bench.git("../source", &["commit", "--quiet", "-am", "two"]);
    bench.git("../source", &["branch", "third", "HEAD~1"]);
    std::fs::create_dir_all(bench.repo.join("build/fetched")).unwrap();
    bench.git("build/fetched", &["init", "--quiet"]);
    let source = bench.repo.join("../source");
    let fetch = ["fetch", "--quiet", source.to_str().unwrap()];
    bench.git("build/fetched", &[&fetch[..], &["third", "side"]].concat());
    bench.git("build/fetched", &["checkout", "--quiet", "FETCH_HEAD"]);
    assert!(!bench.asks("build"));
    let tip = [
        "fetch",
        "--quiet",
        source.to_str().unwrap(),
        "third",
        "side",
    ];
    bench.git("build/fetched", &tip);
    let fetched = std::fs::read_to_string(bench.repo.join("build/fetched/.git/FETCH_HEAD"));
    let fetched = fetched.unwrap();
    let last = fetched.lines().last().unwrap().split('\t').next().unwrap();
    bench.git("build/fetched", &["checkout", "--quiet", last]);
    assert!(!bench.asks("build"));
}

/// Git writes the folder of a submodule into its configuration.
#[test]
fn a_clean_submodule_holds_no_work() {
    let bench = Bench::new();
    bench.clone("build/inner");
    let source = bench.repo.join("../source");
    let add = ["-c", "protocol.file.allow=always", "submodule", "--quiet"];
    let what = ["add", source.to_str().unwrap(), "part"];
    bench.git("build/inner", &[&add[..], &what[..]].concat());
    bench.git("build/inner", &["commit", "--quiet", "-m", "two"]);
    let push = ["push", "--quiet", "origin", "HEAD:refs/heads/other"];
    bench.git("build/inner", &push);
    assert!(!bench.asks("build"));
    bench.put("build/inner/part/kept.txt", "changed");
    assert!(bench.asks("build"));
    // A worktree setting that names another folder is not believed.
    let bench = Bench::new();
    bench.clone("build/inner");
    let elsewhere = bench.repo.join("../source");
    let set = ["config", "core.worktree", elsewhere.to_str().unwrap()];
    bench.git("build/inner", &set);
    assert!(bench.asks("build"));
}

/// The status question must not start the filter for large files.
#[test]
fn asking_about_a_checkout_starts_no_filter() {
    let bench = Bench::new();
    bench.clone("build/inner");
    bench.put("build/inner/.gitattributes", "*.bin filter=lfs\n");
    bench.put("build/inner/big.bin", "1");
    bench.git("build/inner", &["add", "."]);
    bench.git("build/inner", &["commit", "--quiet", "-m", "two"]);
    let program = bench.home.join("git-lfs");
    let ran = bench.home.join("ran");
    std::fs::write(
        &program,
        format!("#!/bin/sh\ntouch '{}'\ncat\n", ran.display()),
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(
        bench.home.join(".gitconfig"),
        "[filter \"lfs\"]\n\tclean = git-lfs clean -- %f\n\tsmudge = git-lfs smudge -- %f\n\tprocess = git-lfs filter-process\n\trequired = true\n",
    )
    .unwrap();
    // Same length, so Git has to read it to know.
    bench.put("build/inner/big.bin", "2");
    let path = format!(
        "{}:{}",
        bench.home.display(),
        std::env::var("PATH").unwrap()
    );
    assert!(bench.asks_with("build", &path));
    assert!(!ran.exists());
}

/// A cache that ignores itself is output of the inner checkout as well.
#[test]
fn a_cache_that_ignores_itself_in_an_inner_checkout_holds_no_work() {
    let bench = Bench::new();
    bench.clone("build/inner");
    bench.put("build/inner/.tool_cache/.gitignore", "*\n");
    bench.put("build/inner/.tool_cache/data", "1");
    assert!(!bench.asks("build/inner/.tool_cache"));
}

/// Whether two spellings are one file is for the disk to say.
#[test]
fn letters_in_another_case_follow_the_disk() {
    let bench = Bench::new();
    bench.clone("build/inner");
    bench.put("build/inner/.gitignore", "*.log\n");
    bench.put("build/inner/Kept.log", "work");
    bench.git("build/inner", &["add", "--force", "Kept.log"]);
    let one_file = bench.repo.join("build/inner/kept.log").exists();
    if !one_file {
        bench.put("build/inner/kept.log", "output");
    }
    assert_eq!(bench.asks("build/inner/kept.log"), one_file);
    assert!(bench.asks("build/inner/Kept.log"));
}

/// The checkout is found before the search runs out of entries.
#[test]
fn a_checkout_beside_many_files_is_found() {
    let bench = Bench::new();
    bench.checkout("build/a");
    for number in 0..200 {
        bench.put(&format!("build/z/{number}.txt"), "");
    }
    assert!(bench.asks("build"));
}

#[path = "workspace_contained_hidden_index_unix_tests.rs"]
mod hidden_index_unix_tests;
