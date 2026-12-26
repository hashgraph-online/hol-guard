#![cfg(unix)]

//! Structured searches and reads inside a repository's own hidden folder,
//! such as `.notes/review` or `.fuzz`. A recursive shell search of the same
//! folder was admitted, because its walk screens every file, but `grep` and
//! `Grep` rooted there were refused as a target, and a committed Dockerfile
//! or requirements list in the folder could not be read at all.

use guard_contracts::GuardExecutionEnvironmentV1;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    root: PathBuf,
    home: PathBuf,
    project: PathBuf,
}

const FILES: [(&str, &str); 7] = [
    (".notes/review/policy.md", "Review every change twice.\n"),
    (".notes/plan.md", "Ship the parser first.\n"),
    (
        ".fuzz/Dockerfile",
        "FROM rust:1\nRUN cargo install cargo-fuzz\n",
    ),
    (".fuzz/build.sh", "#!/bin/sh\ncargo fuzz build\n"),
    (".fuzz/requirements-extra.txt", "atheris==2.3.0\n"),
    ("src/lib.rs", "pub fn parse() {}\n"),
    ("README.md", "widgets\n"),
];

impl Fixture {
    fn new(name: &str, extra: &[(&str, &str)]) -> Self {
        let nonce = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "guard-hidden-root-{name}-{}-{nonce}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home");
        let project = home.join("Code").join("widgets");
        for (path, text) in FILES.iter().chain(extra) {
            let path = project.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        for args in [&["init", "-q"][..], &["add", "-A"][..]] {
            let status = Command::new("git")
                .args(["-c", "init.defaultBranch=main"])
                .args(args)
                .current_dir(&project)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .status()
                .unwrap();
            assert!(status.success());
        }
        Self {
            home: fs::canonicalize(&home).unwrap(),
            project: fs::canonicalize(&project).unwrap(),
            root,
        }
    }

    fn run(&self, harness: &str, tool: &str, input: Value) -> String {
        self.run_from(&self.project, harness, tool, input)
    }

    fn run_from(&self, cwd: &Path, harness: &str, tool: &str, input: Value) -> String {
        let env = GuardExecutionEnvironmentV1 {
            home: Some(self.home.to_string_lossy().into_owned()),
            path: "/usr/bin:/bin".to_owned(),
            environment_digest: "0".repeat(64),
            environment_names: vec!["HOME".to_owned(), "PATH".to_owned()],
            ..Default::default()
        };
        let controls = crate::pretool::workspace_contained_tests::controls();
        crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
            harness,
            "PreToolUse",
            &json!({
                "hook_event_name": "PreToolUse",
                "tool_name": tool,
                "tool_input": input,
                "cwd": cwd.to_string_lossy(),
            }),
            Some(&controls),
            None,
            crate::pretool::PathContext {
                home_dir: self.home.to_str(),
                cwd: cwd.to_str(),
                ..Default::default()
            },
            Some(&env),
        )
        .minimum_action
    }

    fn grep(&self, harness: &str, path: &str) -> String {
        let tool = if harness == "omp" { "grep" } else { "Grep" };
        self.run(
            harness,
            tool,
            json!({"pattern": "change|cargo", "path": path}),
        )
    }

    fn read(&self, harness: &str, path: &str) -> String {
        let (tool, key) = if harness == "omp" {
            ("read", "path")
        } else {
            ("Read", "file_path")
        };
        self.run(harness, tool, json!({ key: self.project.join(path) }))
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

const HARNESSES: [&str; 2] = ["omp", "claude-code"];

#[test]
fn a_search_rooted_in_a_committed_hidden_folder_is_allowed() {
    let fixture = Fixture::new("plain", &[]);
    for harness in HARNESSES {
        for folder in [".notes", ".notes/review", ".fuzz", "./.notes/review"] {
            assert_eq!(fixture.grep(harness, folder), "allow", "{harness} {folder}");
        }
    }
}

#[test]
fn committed_build_files_in_a_hidden_folder_are_read() {
    let fixture = Fixture::new("read", &[]);
    for harness in HARNESSES {
        for file in [
            ".fuzz/Dockerfile",
            ".fuzz/requirements-extra.txt",
            ".fuzz/build.sh",
        ] {
            assert_eq!(fixture.read(harness, file), "allow", "{harness} {file}");
        }
    }
}

#[test]
fn a_hidden_folder_holding_a_secret_keeps_its_review() {
    let fixture = Fixture::new(
        "secret",
        &[
            (".notes/.env", "API_TOKEN=abc\n"),
            (".fuzz/id_rsa.txt", "key\n"),
            (
                ".fuzz/deploy.txt",
                "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n",
            ),
        ],
    );
    for harness in HARNESSES {
        assert_ne!(fixture.grep(harness, ".notes"), "allow", "{harness}");
        assert_ne!(fixture.grep(harness, ".fuzz"), "allow", "{harness}");
        for file in [".fuzz/id_rsa.txt", ".fuzz/deploy.txt"] {
            assert_ne!(fixture.read(harness, file), "allow", "{harness} {file}");
        }
    }
}

#[test]
fn untracked_build_files_and_harness_folders_keep_their_review() {
    let fixture = Fixture::new("untracked", &[(".claude/notes.md", "x\n")]);
    fs::write(
        fixture.project.join(".fuzz/Containerfile"),
        "FROM scratch\n",
    )
    .unwrap();
    fs::write(fixture.project.join(".notes/draft.md"), "draft\n").unwrap();
    for harness in HARNESSES {
        assert_ne!(
            fixture.read(harness, ".fuzz/Containerfile"),
            "allow",
            "{harness}"
        );
        assert_ne!(fixture.grep(harness, ".notes"), "allow", "{harness}");
        assert_ne!(fixture.grep(harness, ".claude"), "allow", "{harness}");
        assert_ne!(fixture.grep(harness, ".git"), "allow", "{harness}");
    }
}

#[test]
fn a_sibling_checkouts_hidden_folder_keeps_its_review() {
    let fixture = Fixture::new("sibling", &[]);
    let session = fixture.home.join("Code").join("app");
    fs::create_dir_all(session.join(".git")).unwrap();
    for harness in HARNESSES {
        let tool = if harness == "omp" { "grep" } else { "Grep" };
        for folder in [".notes", ".notes/review", ".fuzz"] {
            let path = fixture.project.join(folder);
            let input = json!({"pattern": "change", "path": path});
            assert_ne!(
                fixture.run_from(&session, harness, tool, input),
                "allow",
                "{harness} {folder}"
            );
        }
    }
}

#[test]
fn a_committed_makefile_in_a_hidden_folder_keeps_its_review() {
    let fixture = Fixture::new(
        "makefile",
        &[(".fuzz/Makefile", "CC := cc\nfuzz:\n\tcargo fuzz build\n")],
    );
    for harness in HARNESSES {
        assert_ne!(
            fixture.read(harness, ".fuzz/Makefile"),
            "allow",
            "{harness}"
        );
        assert_ne!(fixture.grep(harness, ".fuzz"), "allow", "{harness}");
    }
}

#[test]
fn a_root_below_a_harness_folder_keeps_its_review() {
    let fixture = Fixture::new(
        "harness-ancestor",
        &[(".claude-plugin/review/policy.md", "Review every change.\n")],
    );
    for harness in HARNESSES {
        for folder in [".claude-plugin", ".claude-plugin/review"] {
            assert_ne!(fixture.grep(harness, folder), "allow", "{harness} {folder}");
        }
    }
}
