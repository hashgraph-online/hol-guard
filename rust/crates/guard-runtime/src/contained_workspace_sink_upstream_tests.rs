use std::cell::RefCell;

use super::*;

/// A repository with remotes `origin` and `team/fork`, which fetch with
/// git's default mapping, and `odd`, which maps its `review` branch to
/// `odd/topic` and has a push mapping. Local branches are `main`, `topic`
/// and `feature/x`; `origin/HEAD` points at `origin/topic`. `HEAD` is on
/// `main`. `config` holds any further local values, `worktree` values
/// only git's effective read sees, and a write to `failing` fails.
#[derive(Default)]
struct FakeGit {
    written: RefCell<Vec<String>>,
    config: Vec<(&'static str, &'static str)>,
    worktree: Vec<(&'static str, &'static str)>,
    failing: Option<&'static str>,
}

impl Git for FakeGit {
    fn run(&self, arguments: &[&str]) -> Option<(i32, String)> {
        let known = [
            "refs/heads/main",
            "refs/heads/topic",
            "refs/heads/feature/x",
            "refs/remotes/origin/topic",
            "refs/remotes/team/fork/feature/x",
            "refs/remotes/odd/topic",
            "refs/remotes/origin/HEAD",
        ];
        let config = [
            ("remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*"),
            (
                "remote.team/fork.fetch",
                "+refs/heads/*:refs/remotes/team/fork/*",
            ),
            (
                "remote.odd.fetch",
                "+refs/heads/review:refs/remotes/odd/topic",
            ),
            ("remote.odd.push", "refs/heads/main:refs/heads/review"),
        ];
        let reply = match arguments {
            ["remote"] => (0, "origin\nteam/fork\nodd\nev\u{1b}[2Jil\n".to_owned()),
            ["symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"] => (0, String::new()),
            ["config", "--local", "--null", "--get-all", key]
            | ["config", "--null", "--get-all", key] => {
                let effective = arguments.len() == 4;
                let found: Vec<&str> = config
                    .iter()
                    .chain(&self.config)
                    .chain(self.worktree.iter().filter(|_| effective))
                    .filter(|(name, _)| name == key)
                    .map(|(_, value)| *value)
                    .collect();
                let text: String = found.iter().map(|value| format!("{value}\0")).collect();
                (i32::from(found.is_empty()), text)
            }
            ["config", "--local", key, _] if self.failing == Some(*key) => (5, String::new()),
            ["symbolic-ref", "--quiet", "HEAD"] => (0, "refs/heads/main\n".to_owned()),
            ["check-ref-format", name] => (i32::from(name.ends_with(".lock")), String::new()),
            ["show-ref", "--verify", "--quiet", name] => {
                (i32::from(!known.contains(name)), String::new())
            }
            ["config", "--local", key, value] => {
                self.written.borrow_mut().push(format!("{key}={value}"));
                (0, String::new())
            }
            _ => (1, String::new()),
        };
        Some(reply)
    }
}

fn upstream(branch: &str, remote: &str, merge: &str) -> Upstream {
    Upstream {
        branch: branch.to_owned(),
        remote: remote.to_owned(),
        merge: merge.to_owned(),
    }
}

fn resolved(command: &str) -> Vec<Upstream> {
    let git = FakeGit::default();
    request(command)
        .iter()
        .filter_map(|request| resolve(&git, request))
        .collect()
}

#[test]
fn only_git_s_own_refusal_triggers_the_write() {
    let refusal: &[u8] = b"error: could not lock config file .git/config: Operation not permitted\nerror: unable to write upstream branch configuration\n";
    assert!(refused(&[b"", refusal]));
    assert!(!refused(&[b"error: could not lock config file", b""]));
}

#[test]
fn reads_each_upstream_form_git_could_not_record() {
    assert_eq!(
        resolved("git branch --set-upstream-to=origin/topic"),
        vec![upstream("main", "origin", "refs/heads/topic")]
    );
    assert_eq!(
        resolved("git branch -u origin/topic topic"),
        vec![upstream("topic", "origin", "refs/heads/topic")]
    );
    assert_eq!(
        resolved("git checkout -q -b topic --track origin/topic"),
        vec![upstream("topic", "origin", "refs/heads/topic")]
    );
    assert_eq!(
        resolved("git switch -c topic origin/topic"),
        vec![upstream("topic", "origin", "refs/heads/topic")]
    );
    assert_eq!(
        resolved("git checkout --track team/fork/feature/x"),
        vec![upstream("feature/x", "team/fork", "refs/heads/feature/x")]
    );
    assert_eq!(
        resolved("git push -u origin HEAD:refs/heads/review"),
        vec![upstream("main", "origin", "refs/heads/review")]
    );
    assert_eq!(
        resolved("git push --set-upstream origin topic"),
        vec![upstream("topic", "origin", "refs/heads/topic")]
    );
}

#[test]
fn leaves_every_other_shape_alone() {
    for command in [
        // A remote that is not configured, or a branch that does not exist.
        "git branch -u elsewhere/topic",
        "git push -u elsewhere main",
        "git checkout -b missing --track origin/missing",
        "git branch -u origin/topic absent",
        // No tracking asked for, or tracking refused.
        "git checkout topic",
        "git switch -c topic --no-track origin/topic",
        "git push origin main",
        "git branch topic main",
        // A directory change, a global option, an assignment, a wrapper.
        "cd other && git branch -u origin/topic",
        "git -C other branch -u origin/topic",
        "GIT_DIR=other git branch -u origin/topic",
        "env git branch -u origin/topic",
        // Other git verbs and unknown flags.
        "git config branch.main.remote origin",
        "git remote add origin https://example.invalid/repo.git",
        "git push -u --mirror origin",
        "git push -u origin :topic",
        // A compound command: a later call may not run, or may move HEAD.
        "git branch -u origin/topic && git branch -u origin/topic topic",
        "git branch -u origin/topic; git checkout topic",
        "git add -A && git push -u origin HEAD:refs/heads/review",
        // A symbolic or remapped tracking ref, or a target git chooses.
        "git checkout -b topic --track origin/HEAD",
        "git branch -u odd/topic topic",
        "git push -u origin",
        "git push -u odd main",
        // A name git would refuse.
        "git push -u origin main:refs/heads/x.lock",
    ] {
        assert_eq!(resolved(command), Vec::new(), "{command}");
    }
}

#[test]
fn records_only_the_two_upstream_keys() {
    let git = FakeGit::default();
    assert!(record(
        &git,
        &upstream("topic", "origin", "refs/heads/topic")
    ));
    assert_eq!(
        git.written.into_inner(),
        vec![
            "branch.topic.remote=origin".to_owned(),
            "branch.topic.merge=refs/heads/topic".to_owned(),
        ]
    );
}

#[test]
fn records_both_keys_or_neither() {
    let wanted = upstream("topic", "origin", "refs/heads/topic");
    let multiple = FakeGit {
        config: vec![
            ("branch.topic.merge", "refs/heads/a"),
            ("branch.topic.merge", "refs/heads/b"),
        ],
        ..FakeGit::default()
    };
    assert!(!record(&multiple, &wanted));
    assert!(multiple.written.into_inner().is_empty());

    let restored = FakeGit {
        config: vec![("branch.topic.remote", "team/fork")],
        failing: Some("branch.topic.merge"),
        ..FakeGit::default()
    };
    assert!(!record(&restored, &wanted));
    assert_eq!(
        restored.written.into_inner(),
        vec![
            "branch.topic.remote=origin".to_owned(),
            "branch.topic.remote=team/fork".to_owned(),
        ]
    );

    let unset = FakeGit {
        failing: Some("branch.topic.merge"),
        ..FakeGit::default()
    };
    assert!(!record(&unset, &wanted));
    assert_eq!(
        unset.written.into_inner(),
        vec![
            "branch.topic.remote=origin".to_owned(),
            "--unset=branch.topic.remote".to_owned(),
        ]
    );
}

/// The real host git, in a disposable repository: the refs, names and
/// configuration writes the checks rely on behave as the fake says.
#[test]
fn records_the_upstream_with_the_host_git() {
    let git_program = std::path::Path::new("/usr/bin/git");
    if !git_program.is_file() {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let remote = root.path().join("remote.git");
    let work = root.path().join("work");
    let setup = |cwd: &Path, arguments: &[&str]| {
        let status = std::process::Command::new(git_program)
            .args([
                "-c",
                "user.name=Example",
                "-c",
                "user.email=dev@example.invalid",
            ])
            .args(arguments)
            .current_dir(cwd)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .status()
            .unwrap();
        assert!(status.success(), "{arguments:?}");
    };
    setup(root.path(), &["init", "-q", "--bare", "remote.git"]);
    setup(root.path(), &["init", "-q", "-b", "main", "work"]);
    setup(&work, &["commit", "-q", "--allow-empty", "-m", "one"]);
    setup(
        &work,
        &["remote", "add", "origin", &remote.to_string_lossy()],
    );
    setup(&work, &["push", "-q", "origin", "main:topic"]);
    setup(&work, &["fetch", "-q", "origin"]);
    setup(&work, &["branch", "--no-track", "topic", "origin/topic"]);
    let scratch = tempfile::tempdir().unwrap();
    let git = HostGit {
        git: git_program.to_path_buf(),
        workspace: &work,
        scratch: scratch.path(),
    };
    let found: Vec<Upstream> = request("git checkout -b topic --track origin/topic")
        .iter()
        .chain(&request("git branch -u origin/missing"))
        .filter_map(|request| resolve(&git, request))
        .collect();
    assert_eq!(found, vec![upstream("topic", "origin", "refs/heads/topic")]);
    assert!(record(&git, &found[0]));
    let (_, merge) = git.run(&["config", "--get", "branch.topic.merge"]).unwrap();
    assert_eq!(merge.trim(), "refs/heads/topic");
}

#[test]
fn reads_the_mappings_git_acts_on() {
    let request = Request::Push {
        remote: "origin".to_owned(),
        source: "main".to_owned(),
        target: None,
    };
    assert!(resolve(&FakeGit::default(), &request).is_some());
    let mapped = FakeGit {
        worktree: vec![("remote.origin.push", "refs/heads/main:refs/heads/review")],
        ..FakeGit::default()
    };
    assert_eq!(resolve(&mapped, &request), None);
    let remapped = FakeGit {
        worktree: vec![(
            "remote.origin.fetch",
            "+refs/heads/review:refs/remotes/origin/topic",
        )],
        ..FakeGit::default()
    };
    let track = Request::Track {
        local: Local::Named("topic".to_owned()),
        start: "origin/topic".to_owned(),
    };
    assert!(resolve(&FakeGit::default(), &track).is_some());
    assert_eq!(resolve(&remapped, &track), None);
}

#[test]
fn never_resolves_a_remote_name_with_a_control_character() {
    let request = Request::Push {
        remote: "ev\u{1b}[2Jil".to_owned(),
        source: "main".to_owned(),
        target: None,
    };
    assert_eq!(resolve(&FakeGit::default(), &request), None);
}

#[test]
fn never_records_over_a_worktree_s_own_branch_settings() {
    let wanted = upstream("topic", "origin", "refs/heads/topic");
    let shadowed = FakeGit {
        worktree: vec![
            ("branch.topic.remote", "team/fork"),
            ("branch.topic.merge", "refs/heads/main"),
        ],
        ..FakeGit::default()
    };
    assert!(!record(&shadowed, &wanted));
    assert!(shadowed.written.borrow().is_empty());
    assert!(record(&FakeGit::default(), &wanted));
}
