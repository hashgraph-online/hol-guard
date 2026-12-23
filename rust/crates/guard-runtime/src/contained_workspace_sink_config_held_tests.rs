use std::cell::{Cell, RefCell};
use std::sync::Mutex;

use guard_contracts::EffectTier;
use guard_egress_broker::{EffectRelease, HeldEffect, Release};

use super::*;

/// Git with one local value table, recording every write.
struct FakeGit {
    local: RefCell<Vec<(String, String)>>,
    writes: RefCell<Vec<Vec<String>>>,
    write_fails: bool,
    /// After this many local reads, another git process sets the key.
    drift: Option<(usize, &'static str, &'static str)>,
    reads: Cell<usize>,
}

impl FakeGit {
    fn with(local: &[(&str, &str)]) -> Self {
        Self {
            local: RefCell::new(
                local
                    .iter()
                    .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                    .collect(),
            ),
            writes: RefCell::default(),
            write_fails: false,
            drift: None,
            reads: Cell::new(0),
        }
    }
}

impl Git for FakeGit {
    fn run(&self, arguments: &[&str]) -> Option<(i32, String)> {
        match arguments {
            ["rev-parse", "--path-format=absolute", "--git-common-dir"] => {
                Some((0, "/work/example/.git\n".to_owned()))
            }
            ["config", "--local", "--null", "--get-all", key]
            | ["config", "--null", "--get-all", key] => {
                if arguments[1] == "--local" {
                    self.reads.set(self.reads.get() + 1);
                    if let Some((after, name, value)) = self.drift {
                        if self.reads.get() > after {
                            let mut local = self.local.borrow_mut();
                            local.retain(|(key, _)| key != name);
                            local.push((name.to_owned(), value.to_owned()));
                        }
                    }
                }
                let values: Vec<String> = self
                    .local
                    .borrow()
                    .iter()
                    .filter(|(name, _)| name == key)
                    .map(|(_, value)| format!("{value}\0"))
                    .collect();
                Some(if values.is_empty() {
                    (1, String::new())
                } else {
                    (0, values.concat())
                })
            }
            ["check-ref-format", name] => Some((i32::from(name.contains('~')), String::new())),
            ["remote", "add", name, url] => {
                self.writes
                    .borrow_mut()
                    .push(arguments.iter().map(|word| (*word).to_owned()).collect());
                let mut local = self.local.borrow_mut();
                local.push((format!("remote.{name}.url"), (*url).to_owned()));
                local.push((
                    format!("remote.{name}.fetch"),
                    format!("+refs/heads/*:refs/remotes/{name}/*"),
                ));
                Some((0, String::new()))
            }
            ["config", "--local", key, value] => {
                self.writes
                    .borrow_mut()
                    .push(arguments.iter().map(|word| (*word).to_owned()).collect());
                if self.write_fails {
                    return Some((4, String::new()));
                }
                let mut local = self.local.borrow_mut();
                local.retain(|(name, _)| name != key);
                local.push(((*key).to_owned(), (*value).to_owned()));
                Some((0, String::new()))
            }
            _ => None,
        }
    }
}

/// A releaser with one fixed answer.
#[derive(Debug, Default)]
struct Answers {
    answer: Option<Release>,
    unattended: bool,
    asked: Mutex<Vec<HeldEffect>>,
    settled: Mutex<Vec<bool>>,
}

impl Answers {
    fn answering(answer: Release) -> Self {
        Self {
            answer: Some(answer),
            ..Self::default()
        }
    }
}

impl EffectRelease for Answers {
    fn release(&self, _effect: &HeldEffect) -> Release {
        self.answer.unwrap_or(Release::Ask)
    }

    fn ask(&self, effect: &HeldEffect) {
        self.asked.lock().unwrap().push(effect.clone());
    }

    fn unattended(&self) -> bool {
        self.unattended
    }

    fn settled(&self, _effect: &HeldEffect, sent: bool) {
        self.settled.lock().unwrap().push(sent);
    }
}

fn change(key: &str, value: &str) -> Change {
    Change::Set {
        key: key.to_owned(),
        value: value.to_owned(),
    }
}

fn remote(name: &str, url: &str) -> Change {
    Change::AddRemote {
        name: name.to_owned(),
        url: url.to_owned(),
    }
}

#[test]
fn reads_only_one_plain_local_config_set() {
    assert_eq!(
        request("git config core.hooksPath tools/hooks"),
        Some(change("core.hookspath", "tools/hooks"))
    );
    assert_eq!(
        request("git config set --local Remote.Example-Org.PushURL https://example.invalid/r.git"),
        Some(change(
            "remote.Example-Org.pushurl",
            "https://example.invalid/r.git"
        ))
    );
    for command in [
        "git config --global core.hooksPath tools/hooks",
        "git config --add core.hooksPath tools/hooks",
        "git config --file other core.hooksPath tools/hooks",
        "git -C other config core.hooksPath tools/hooks",
        "git -c a.b=c config core.hooksPath tools/hooks",
        "git config core.hooksPath",
        "git config --unset core.hooksPath",
        "git config core.hooksPath tools/hooks && make",
        "env A=1 git config core.hooksPath tools/hooks",
        "git config hookspath tools/hooks",
        "git config core.1name value",
        "git config -core.name value",
        "git commit -m 'config core.hooksPath x'",
        "",
    ] {
        assert_eq!(request(command), None, "{command}");
    }
}

#[test]
fn never_offers_a_credential_key_or_value() {
    for command in [
        "git config credential.helper store",
        "git config http.extraHeader 'X-Example: 1'",
        "git config http.cookieFile cookies.txt",
        "git config http.sslKey key.pem",
        "git config remote.origin.url https://user:pass@example.invalid/r.git",
        "git config remote.origin.url https://user@example.invalid/r.git",
        "git config user.name $'line\\nbreak'",
        "git config core.editor --global",
    ] {
        assert_eq!(request(command), None, "{command}");
    }
    assert_eq!(
        request("git config remote.origin.url https://example.invalid/team@1/r.git"),
        Some(change(
            "remote.origin.url",
            "https://example.invalid/team@1/r.git"
        ))
    );
}

#[test]
fn records_a_review_previewed_as_the_diff() {
    let git = FakeGit::with(&[("core.hookspath", ".githooks")]);
    let releaser = Answers::default();
    let wanted = change("core.hookspath", "tools/hooks");
    assert_eq!(settle(&git, &releaser, "session-a", &wanted), Outcome::Held);
    assert!(git.writes.borrow().is_empty());
    let asked = releaser.asked.lock().unwrap();
    let [effect] = asked.as_slice() else {
        panic!("one review");
    };
    assert_eq!(effect.session, "session-a");
    assert_eq!(effect.tier, EffectTier::HeldCrossing);
    assert_eq!(effect.binding.class.as_str(), "host-trigger.write.held");
    assert_eq!(effect.preview.destination, "repository configuration");
    assert_eq!(
        effect.preview.items,
        vec![
            "- core.hookspath = .githooks".to_owned(),
            "+ core.hookspath = tools/hooks".to_owned()
        ]
    );
}

#[test]
fn applies_a_released_change_on_the_host() {
    for answer in [
        Release::Once,
        Release::Always,
        Release::Grant,
        Release::Rule,
    ] {
        let git = FakeGit::with(&[]);
        let releaser = Answers::answering(answer);
        let wanted = change("core.hookspath", "tools/hooks");
        assert_eq!(
            settle(&git, &releaser, "session-a", &wanted),
            Outcome::Applied
        );
        assert_eq!(
            git.writes.borrow().as_slice(),
            [["config", "--local", "core.hookspath", "tools/hooks"]]
        );
        assert_eq!(*releaser.settled.lock().unwrap(), vec![true]);
        assert!(releaser.asked.lock().unwrap().is_empty());
    }
}

#[test]
fn a_failed_write_gives_an_allow_once_back() {
    let mut git = FakeGit::with(&[]);
    git.write_fails = true;
    let releaser = Answers::answering(Release::Once);
    let wanted = change("core.hookspath", "tools/hooks");
    assert_eq!(
        settle(&git, &releaser, "session-a", &wanted),
        Outcome::Refused
    );
    assert_eq!(*releaser.settled.lock().unwrap(), vec![false]);
}

#[test]
fn an_unattended_host_records_nothing() {
    let git = FakeGit::with(&[]);
    let releaser = Answers {
        unattended: true,
        ..Answers::default()
    };
    let wanted = change("core.hookspath", "tools/hooks");
    assert_eq!(
        settle(&git, &releaser, "session-a", &wanted),
        Outcome::Refused
    );
    assert!(releaser.asked.lock().unwrap().is_empty());
    let refusing = Answers::answering(Release::Refuse);
    assert_eq!(
        settle(&git, &refusing, "session-a", &wanted),
        Outcome::Refused
    );
    assert!(git.writes.borrow().is_empty());
}

#[test]
fn leaves_a_key_with_several_values_alone() {
    let git = FakeGit::with(&[
        ("remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*"),
        ("remote.origin.fetch", "+refs/tags/*:refs/tags/*"),
    ]);
    let releaser = Answers::answering(Release::Always);
    let wanted = change(
        "remote.origin.fetch",
        "+refs/heads/main:refs/remotes/origin/main",
    );
    assert_eq!(
        settle(&git, &releaser, "session-a", &wanted),
        Outcome::Refused
    );
    assert!(git.writes.borrow().is_empty());
}

#[test]
fn a_value_already_in_place_needs_no_review() {
    let git = FakeGit::with(&[("core.hookspath", "tools/hooks")]);
    let releaser = Answers::default();
    let wanted = change("core.hookspath", "tools/hooks");
    assert_eq!(
        settle(&git, &releaser, "session-a", &wanted),
        Outcome::Applied
    );
    assert!(git.writes.borrow().is_empty());
    assert!(releaser.asked.lock().unwrap().is_empty());
}

#[test]
fn binds_always_allow_to_the_setting_and_allow_once_to_the_diff() {
    let wanted = change("core.hookspath", "tools/hooks");
    let unset = [("core.hookspath".to_owned(), Vec::new())];
    let set = [("core.hookspath".to_owned(), vec![".githooks".to_owned()])];
    let from_none = binding("/work/example/.git", &wanted, &unset).unwrap();
    let from_old = binding("/work/example/.git", &wanted, &set).unwrap();
    let other_repo = binding("/work/other/.git", &wanted, &unset).unwrap();
    let other_value = binding(
        "/work/example/.git",
        &change("core.hookspath", "elsewhere"),
        &unset,
    )
    .unwrap();
    let as_remote = binding("/work/example/.git", &remote("core", "tools/hooks"), &unset).unwrap();
    assert_ne!(from_none.key, as_remote.key);
    assert_eq!(from_none.key, from_old.key);
    assert_ne!(from_none.digest, from_old.digest);
    assert_ne!(from_none.key, other_repo.key);
    assert_ne!(from_none.key, other_value.key);
}

#[test]
fn reads_one_plain_remote_add() {
    assert_eq!(
        request("git remote add upstream-org https://example.invalid/r.git"),
        Some(remote("upstream-org", "https://example.invalid/r.git"))
    );
    for command in [
        "git remote add -f upstream https://example.invalid/r.git",
        "git remote add --mirror=fetch upstream https://example.invalid/r.git",
        "git remote add upstream",
        "git remote set-url origin https://example.invalid/r.git",
        "git remote add -x https://example.invalid/r.git",
        "git remote add .hidden https://example.invalid/r.git",
        "git remote add a..b https://example.invalid/r.git",
        "git remote add tokens https://example.invalid/r.git",
        "git remote add upstream https://user:pass@example.invalid/r.git",
    ] {
        assert_eq!(request(command), None, "{command}");
    }
}

#[test]
fn holds_and_applies_a_new_remote() {
    let wanted = remote("upstream", "https://example.invalid/r.git");
    let git = FakeGit::with(&[]);
    let releaser = Answers::default();
    assert_eq!(settle(&git, &releaser, "session-a", &wanted), Outcome::Held);
    let asked = releaser.asked.lock().unwrap();
    assert_eq!(asked[0].preview.operation, "remote add");
    assert_eq!(
        asked[0].preview.items,
        vec![
            "+ remote.upstream.url = https://example.invalid/r.git".to_owned(),
            "+ remote.upstream.fetch = +refs/heads/*:refs/remotes/upstream/*".to_owned()
        ]
    );
    let releaser = Answers::answering(Release::Once);
    assert_eq!(
        settle(&git, &releaser, "session-a", &wanted),
        Outcome::Applied
    );
    assert_eq!(
        git.writes.borrow().as_slice(),
        [["remote", "add", "upstream", "https://example.invalid/r.git"]]
    );
}

#[test]
fn leaves_an_existing_remote_to_git() {
    let wanted = remote("upstream", "https://example.invalid/r.git");
    let git = FakeGit::with(&[("remote.upstream.url", "https://example.invalid/old.git")]);
    let releaser = Answers::answering(Release::Always);
    assert_eq!(
        settle(&git, &releaser, "session-a", &wanted),
        Outcome::Refused
    );
    assert!(git.writes.borrow().is_empty());
    assert!(releaser.asked.lock().unwrap().is_empty());
}

#[test]
fn reads_git_refusing_its_configuration_lock() {
    let output = b"error: could not lock config file .git/config: Operation not permitted\n";
    assert!(refused(&[b"", output]));
    assert!(!refused(&[b"fatal: not a git repository\n"]));
}

#[test]
fn a_value_ending_in_a_carriage_return_is_not_the_one_asked_for() {
    let git = FakeGit::with(&[("core.hookspath", "tools/hooks\r")]);
    let releaser = Answers::default();
    let wanted = change("core.hookspath", "tools/hooks");
    assert_eq!(
        settle(&git, &releaser, "session-a", &wanted),
        Outcome::Refused
    );
    assert!(git.writes.borrow().is_empty());
}

#[test]
fn leaves_what_the_review_could_not_show_whole_to_git() {
    let long = "x".repeat(600);
    let credential = "https://user:pass@example.invalid/repo.git";
    for (key, current, value) in [
        ("core.hookspath", "", long.as_str()),
        (
            "remote.origin.url",
            credential,
            "https://example.invalid/repo.git",
        ),
    ] {
        let local = [(key, current)];
        let git = FakeGit::with(if current.is_empty() { &[] } else { &local });
        let releaser = Answers::default();
        assert_eq!(
            settle(&git, &releaser, "session-a", &change(key, value)),
            Outcome::Refused
        );
        assert!(releaser.asked.lock().unwrap().is_empty());
        assert!(git.writes.borrow().is_empty());
    }
}

#[test]
fn keeps_a_value_another_git_wrote_after_the_review_read() {
    let mut git = FakeGit::with(&[("core.hookspath", ".githooks")]);
    git.drift = Some((1, "core.hookspath", "elsewhere"));
    let releaser = Answers::answering(Release::Once);
    let wanted = change("core.hookspath", "tools/hooks");
    assert_eq!(
        settle(&git, &releaser, "session-a", &wanted),
        Outcome::Refused
    );
    assert!(git.writes.borrow().is_empty());
    assert_eq!(*releaser.settled.lock().unwrap(), vec![false]);
}

#[test]
fn never_offers_text_the_review_card_would_draw_otherwise() {
    for hidden in ['\u{202e}', '\u{2066}', '\u{200b}', '\u{feff}', '\u{00ad}'] {
        for command in [
            format!("git config core.pager less{hidden}-R"),
            format!("git config core.pager{hidden} less"),
            format!("git remote add origin{hidden} https://example.invalid/r.git"),
            format!("git remote add origin https://example.invalid/r{hidden}.git"),
        ] {
            assert_eq!(request(&command), None, "{command:?}");
        }
    }
}
