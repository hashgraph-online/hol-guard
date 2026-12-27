#![cfg(unix)]

use super::super::ignore_probe::IgnoreProbe;
use super::lose_work;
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

    fn git(&self, folder: &str, arguments: &[&str]) {
        let identity = ["-c", "user.name=a", "-c", "user.email=a@example.com"];
        assert!(std::process::Command::new("git")
            .current_dir(self.repo.join(folder))
            .env("GIT_CONFIG_NOSYSTEM", "1")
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
        let environment = guard_contracts::GuardExecutionEnvironmentV1 {
            path: std::env::var("PATH").unwrap(),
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
