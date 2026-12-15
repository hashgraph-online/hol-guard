//! What the git outbox tests share: a box client that runs the real `git`,
//! a local remote behind the outbox, and the lent value the screen looks for.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;

use crate::rig::*;
use guard_contracts::CredentialFamilyV1;
use guard_egress_broker::{
    Config, Credentials, Host, Lent, Outbox, OutboxConfig, PinnedRemote, Profile, Session,
    OUTBOX_HOST,
};

pub const GIT_HOST: &str = "git.example.test";
pub const USER: &str = "example-user";
pub const SECRET: &str = "synthetic-outbox-lent-value";
pub const LITERAL: &str = "SYNTHETIC_LITERAL_SECRET_VALUE";

pub fn git_in(dir: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new("git")
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_AUTHOR_NAME", "Example Author")
        .env("GIT_AUTHOR_EMAIL", "author@example.test")
        .env("GIT_COMMITTER_NAME", "Example Author")
        .env("GIT_COMMITTER_EMAIL", "author@example.test")
        .current_dir(dir)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

pub fn ok(output: &Output) -> String {
    assert!(
        output.status.success(),
        "git failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

pub struct Fixture {
    pub rig: Rig,
    pub session: Arc<Session>,
    pub outbox: Arc<Outbox>,
    pub _dir: tempfile::TempDir,
    pub root: PathBuf,
    pub home: PathBuf,
    /// The remote's bare repository.
    pub bare: PathBuf,
    /// The box's clone.
    pub work: PathBuf,
    pub box_config: Vec<String>,
}

impl Fixture {
    /// A local remote with one commit on `main`, a clone of it, and an
    /// outbox that pins it.
    pub fn local() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let home = root.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let bare = root.join("remote.git");
        ok(&git_in(
            &root,
            &home,
            &["init", "-q", "--bare", "-b", "main", "remote.git"],
        ));
        seed(&root.join("seed"), &home, bare.to_str().unwrap());
        let work = root.join("work");
        ok(&git_in(
            &root,
            &home,
            &["clone", "-q", bare.to_str().unwrap(), "work"],
        ));
        let remote = PinnedRemote::local(&bare).unwrap();
        let rig = rig(Config::default());
        let outbox = Arc::new(Outbox::new(
            OutboxConfig {
                staging: root.join("staging"),
                git: PathBuf::from("git"),
                remotes: vec![remote.clone()],
                protected: vec!["release/*".to_owned(), "refs/heads/hotfix/*".to_owned()],
            },
            Some(Arc::new(|text: &str| text.contains(LITERAL))),
        ));
        let mut context = rig.context(Profile::Standard, &[]);
        context.credentials = lent_elsewhere();
        context.outbox = Some(outbox.clone());
        let session = rig.session_with(context, 1 << 20);
        let ca = root.join("box-ca.pem");
        std::fs::write(&ca, rig.box_authority.certificate_pem()).unwrap();
        let proxy = session.proxy_url("127.0.0.1", rig.broker.port());
        let box_config = vec![
            format!("http.proxy={}", proxy.as_str()),
            format!("http.sslCAInfo={}", ca.display()),
            format!(
                "url.https://{OUTBOX_HOST}/{}.git.insteadOf={}",
                remote.id,
                bare.display()
            ),
        ];
        Fixture {
            rig,
            session,
            outbox,
            _dir: dir,
            root,
            home,
            bare,
            work,
            box_config,
        }
    }

    /// Run the box's git in its clone, through the broker.
    pub fn boxed(&self, args: &[&str]) -> Output {
        self.boxed_in(&self.work, args)
    }

    pub fn boxed_in(&self, dir: &Path, args: &[&str]) -> Output {
        let mut all: Vec<String> = Vec::new();
        for value in &self.box_config {
            all.push("-c".to_owned());
            all.push(value.clone());
        }
        all.extend(args.iter().map(|a| (*a).to_owned()));
        let refs: Vec<&str> = all.iter().map(String::as_str).collect();
        git_in(dir, &self.home, &refs)
    }

    pub fn commit(&self, path: &str, text: impl AsRef<[u8]>) -> String {
        let file = self.work.join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, text).unwrap();
        ok(&git_in(&self.work, &self.home, &["add", "-A"]));
        ok(&git_in(
            &self.work,
            &self.home,
            &["commit", "-q", "-m", path],
        ));
        self.head()
    }

    pub fn head(&self) -> String {
        ok(&git_in(&self.work, &self.home, &["rev-parse", "HEAD"]))
    }

    pub fn remote_ref(&self, name: &str) -> Option<String> {
        let output = git_in(
            &self.bare,
            &self.home,
            &["rev-parse", "--verify", "-q", name],
        );
        output
            .status
            .success()
            .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
    }

    pub fn effects(&self) -> Vec<&'static str> {
        self.rig
            .audit
            .events()
            .iter()
            .filter_map(|e| e.effect)
            .collect()
    }
}

/// A value the session lends to some other host, so the known-secret
/// screen has something to find.
pub fn lent_elsewhere() -> Credentials {
    let lent = Lent::new(
        CredentialFamilyV1::GitHttps,
        USER.to_owned(),
        SECRET.to_owned(),
    )
    .unwrap();
    Credentials::new(BTreeMap::from([(
        Host::parse("elsewhere.example.test").unwrap(),
        lent,
    )]))
}

/// Commit one file in a new repository at `seed` and push it to `remote`.
pub fn seed(seed: &Path, home: &Path, remote: &str) {
    std::fs::create_dir_all(seed).unwrap();
    ok(&git_in(seed, home, &["init", "-q", "-b", "main"]));
    std::fs::write(seed.join("README.md"), "example\n").unwrap();
    ok(&git_in(seed, home, &["add", "-A"]));
    ok(&git_in(seed, home, &["commit", "-q", "-m", "seed"]));
    ok(&git_in(seed, home, &["push", "-q", remote, "main"]));
}

pub fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}
