use super::super::{begin, evaluate, finish, Begun, Roots};
use super::*;
use serde_json::json;
use std::fs;
use std::os::unix::fs::symlink;

/// What `git init` and an ordinary test write.
const PLAIN: &str = "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\
                     [user]\n\tname = Fixture\n\temail = f@example.invalid\n\
                     [remote \"origin\"]\n\turl = https://example.invalid/shop.git\n\
                     \tfetch = +refs/heads/*:refs/remotes/origin/*\n\
                     [branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n\
                     [commit]\n\tgpgsign = false\n";

struct Fixture {
    _root: tempfile::TempDir,
    home: PathBuf,
    work: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(root.path()).unwrap();
        let (home, work) = (base.join("guard-home"), base.join("storefront"));
        fs::create_dir(&home).unwrap();
        fs::create_dir(&work).unwrap();
        Self {
            _root: root,
            home,
            work,
        }
    }

    /// A repository at `at`, as `git init` leaves one.
    fn repository(&self, at: &str) -> PathBuf {
        let git = self.work.join(at);
        fs::create_dir_all(git.join("hooks")).unwrap();
        fs::write(git.join("hooks/pre-commit.sample"), "#!/bin/sh\n").unwrap();
        fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(git.join("config"), PLAIN).unwrap();
        git
    }

    fn begin(&self) -> Begun {
        let roots = Roots {
            searched: std::slice::from_ref(&self.work),
            later: &[],
            new_repositories: true,
        };
        begin(&self.home, &roots, None, std::process::id()).unwrap()
    }

    fn end(&self, begun: &Begun) -> String {
        finish(&self.home, begun.record.as_ref().unwrap())
            .unwrap()
            .join("\n")
    }
}

fn restore(said: &str) {
    for command in said
        .lines()
        .filter_map(|line| line.trim().strip_prefix("restore: "))
    {
        let status = std::process::Command::new("sh")
            .args(["-c", command])
            .status()
            .unwrap();
        assert!(status.success(), "{command}");
    }
}

#[test]
fn a_new_repository_with_a_hook_moves_out_whole_and_can_be_restored() {
    // With and without a repository at launch.
    for own in [false, true] {
        let fixture = Fixture::new();
        if own {
            fixture.repository(".git");
        }
        let begun = fixture.begin();
        let git = fixture.repository("vendor/.git");
        fs::write(git.join("hooks/pre-commit"), "#!/bin/sh\n").unwrap();
        fs::write(fixture.work.join("vendor/a.py"), "a\n").unwrap();

        let said = fixture.end(&begun);

        assert!(!git.exists(), "{said}");
        assert!(fixture.work.join("vendor/a.py").exists());
        assert_eq!(fixture.work.join(".git").exists(), own);
        assert!(said.contains("1 new Git repository out"), "{said}");
        restore(&said);
        assert!(git.join("hooks/pre-commit").exists());
    }
}

#[test]
fn a_new_repository_without_hooks_or_programs_stays() {
    let fixture = Fixture::new();
    let begun = fixture.begin();
    let git = fixture.repository("vendor/.git");
    // Branches may have any name, and so may a linked worktree's folder.
    fs::create_dir_all(git.join("refs/heads/hooks")).unwrap();
    fs::write(git.join("refs/heads/hooks/topic"), "0\n").unwrap();
    fs::write(git.join("refs/heads/config"), "0\n").unwrap();
    fs::create_dir_all(git.join("refs/remotes/origin")).unwrap();
    fs::write(
        git.join("refs/remotes/origin/HEAD"),
        "ref: refs/remotes/origin/main\n",
    )
    .unwrap();
    fs::write(git.join("refs/remotes/origin/config"), "0\n").unwrap();
    fs::create_dir_all(git.join("worktrees/side")).unwrap();
    fs::write(git.join("worktrees/side/HEAD"), "ref: refs/heads/side\n").unwrap();
    fs::write(git.join("worktrees/side/commondir"), "../..\n").unwrap();
    let bare = fixture.repository("mirror.git");

    assert_eq!(fixture.end(&begun), "");
    assert!(git.join("HEAD").exists() && bare.join("HEAD").exists());
}

#[test]
fn a_repository_that_was_there_is_never_moved() {
    let fixture = Fixture::new();
    let git = fixture.repository(".git");
    let begun = fixture.begin();
    // Its owner may change it, or move it, while the tests run.
    fs::write(git.join("hooks/pre-commit"), "#!/bin/sh\n").unwrap();
    let moved = fixture.work.join("moved.git");
    fs::rename(&git, &moved).unwrap();

    assert_eq!(fixture.end(&begun), "");
    assert!(moved.join("hooks/pre-commit").exists());
}

#[test]
fn a_folder_that_only_gained_a_head_keeps_everything_else() {
    let fixture = Fixture::new();
    let own = fixture.repository(".git");
    let begun = fixture.begin();
    let config = format!("{PLAIN}[core]\n\thooksPath = tools\n");
    fs::write(fixture.work.join("config"), config).unwrap();
    fs::write(fixture.work.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    // Behind it, so it is only seen once that `HEAD` is gone.
    let behind = fixture.repository("vendor/.git");
    fs::write(behind.join("hooks/pre-commit"), "#!/bin/sh\n").unwrap();

    let said = fixture.end(&begun);

    assert!(!fixture.work.join("HEAD").exists(), "{said}");
    assert!(!behind.exists(), "{said}");
    assert!(fixture.work.join("config").exists() && own.join("HEAD").exists());
    assert!(said.contains("2 new Git repositories"), "{said}");
}

#[test]
fn an_empty_git_folder_from_before_is_judged_like_a_new_one() {
    let fixture = Fixture::new();
    fs::create_dir(fixture.work.join(".git")).unwrap();
    let begun = fixture.begin();
    let git = fixture.repository(".git");
    fs::write(git.join("hooks/pre-commit"), "#!/bin/sh\n").unwrap();
    let said = fixture.end(&begun);
    assert!(!git.exists(), "{said}");
}

#[test]
fn hooks_and_settings_that_may_start_a_program_are_told_apart() {
    let fixture = Fixture::new();
    let judged = |change: &dyn Fn(&Path)| {
        let git = fixture.repository("one.git");
        change(&git);
        let starts = starts_a_program(&git, &mut Budget::new(super::super::SETTLE)).unwrap();
        fs::remove_dir_all(&git).unwrap();
        starts
    };
    assert!(!judged(&|_| {}));
    for config in [
        "[core]\n\thooksPath = tools\n",
        "[CORE]\n\tFsMonitor = tools/watch\n",
        "[core] sshCommand = tools/ssh\n",
        "[core]sshCommand=[a]\n",
        "[core]\n\tbare = false \\\n\thooksPath = tools\n",
        "[alias]\n\tst = !tools/status\n",
        "[filter \"a\"]\n\tclean = tools/clean\n",
        "[include]\n\tpath = more\n",
        "[remote \"a\"]\n\turl = ext::tools/remote\n",
        "[remote \"a\"]\n\turl = ext:\":\"tools/remote\n",
        "[remote \"a\"]\n\tuploadpack = tools/pack\n",
        "[submodule \"a\"]\n\tupdate = !tools/update\n",
        "[commit]\n\tgpgsign = true\n",
        "not a config \u{1}\n",
    ] {
        assert!(
            judged(&|git: &Path| fs::write(git.join("config"), config).unwrap()),
            "{config}"
        );
    }
    for config in ["", PLAIN, "; note \\\n[core]\r\n\tfsmonitor = false\r\n"] {
        assert!(
            !judged(&|git: &Path| fs::write(git.join("config"), config).unwrap()),
            "{config}"
        );
    }
    assert!(judged(&|git: &Path| {
        fs::write(git.join("config.worktree"), "[core]\n\tpager = tools\n").unwrap();
    }));
    assert!(judged(&|git: &Path| {
        fs::write(git.join("commondir"), "../other\n").unwrap();
    }));
    assert!(judged(&|git: &Path| {
        fs::remove_dir_all(git.join("hooks")).unwrap();
        symlink("../tools", git.join("hooks")).unwrap();
    }));
    assert!(judged(&|git: &Path| {
        let module = git.join("modules/part");
        fs::create_dir_all(module.join("hooks")).unwrap();
        fs::write(module.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(module.join("hooks/update"), "#!/bin/sh\n").unwrap();
    }));
}

#[test]
fn only_a_caller_that_asks_gets_the_check_of_new_repositories() {
    for asked in [false, true] {
        let fixture = Fixture::new();
        let mut request = json!({"guard_home": fixture.home, "workspace": fixture.work,
                                 "linked_git": null, "owner": std::process::id()});
        if asked {
            request["new_repositories"] = json!(true);
        }
        let begun = evaluate("git_data_links_begin", &request).unwrap()["value"].clone();
        let git = fixture.repository(".git");
        fs::write(git.join("hooks/pre-commit"), "#!/bin/sh\n").unwrap();
        let ended = evaluate(
            "git_data_links_settle",
            &json!({"guard_home": fixture.home, "record": begun["record"],
                    "marker": begun["marker"], "sentinel": begun["sentinel"]}),
        )
        .unwrap();
        assert_eq!(git.exists(), !asked, "{ended}");
        assert_eq!(
            ended["value"]["notes"].as_array().unwrap().len(),
            usize::from(asked)
        );
    }
}
