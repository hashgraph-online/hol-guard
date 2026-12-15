#![cfg(unix)]

use crate::pretool::evaluate_pre_tool_envelope_with_context;
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    root: PathBuf,
    home: PathBuf,
    repo: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let nonce = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!(
                "guard-grep-path-glob-{name}-{}-{nonce}",
                std::process::id()
            ));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home");
        let repo = home.join("work/sample-app");
        for dir in [".github/workflows", "src", "config"] {
            fs::create_dir_all(repo.join(dir)).unwrap();
        }
        fs::write(repo.join(".github/workflows/ci.yml"), "on: push\n").unwrap();
        fs::write(repo.join("src/main.rs"), "fn main() {}\n").unwrap();
        fs::write(repo.join("config/app.toml"), "name = \"sample\"\n").unwrap();
        fs::write(repo.join("config/.env"), "API_TOKEN=sample-value\n").unwrap();
        Self {
            root: fs::canonicalize(&root).unwrap(),
            home: fs::canonicalize(&home).unwrap(),
            repo: fs::canonicalize(&repo).unwrap(),
        }
    }

    fn grep(&self, harness: &str, input: serde_json::Value) -> String {
        evaluate_pre_tool_envelope_with_context(
            harness,
            "PreToolUse",
            &json!({"hook_event_name": "PreToolUse", "tool_name": "Grep", "tool_input": input}),
            None,
            None,
            self.home.to_str(),
            self.repo.to_str(),
        )
        .minimum_action
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn a_path_shaped_grep_glob_that_selects_no_sensitive_file_is_allowed() {
    let f = Fixture::new("allowed");
    let repo = f.repo.to_string_lossy().into_owned();
    for harness in ["qoder", "claude-code"] {
        for input in [
            json!({"pattern": "push", "glob": ".github/workflows/*.yml", "path": repo}),
            json!({"pattern": "push", "glob": ".github/workflows/*.yml"}),
            json!({"pattern": "main", "glob": "src/*.rs", "output_mode": "content"}),
            json!({"pattern": "name", "glob": "config/*.toml"}),
            json!({"pattern": "main", "glob": "src/**/*.{rs,toml}"}),
        ] {
            assert_eq!(f.grep(harness, input.clone()), "allow", "{harness} {input}");
        }
    }
}

#[test]
fn a_path_shaped_grep_glob_that_can_select_a_credential_file_keeps_its_review() {
    let f = Fixture::new("refused");
    let repo = f.repo.to_string_lossy().into_owned();
    for harness in ["qoder", "claude-code"] {
        for glob in [
            "config/*",
            "config/.env",
            "**/config/.*",
            // ripgrep may strip less of the path than the root, so a glob
            // spelled from an ancestor still reaches the file.
            "sample-app/config/*",
            "work/sample-app/config/.env",
            "*/sample-app/config/*",
            "config/[.]env",
            "./config/*",
            "config/../config/*",
        ] {
            assert_ne!(
                f.grep(
                    harness,
                    json!({"pattern": "API", "glob": glob, "path": repo})
                ),
                "allow",
                "{harness} {glob}"
            );
        }
    }
}

#[test]
fn a_path_shaped_grep_glob_that_selects_a_root_secret_keeps_its_review() {
    let f = Fixture::new("root-secret");
    fs::write(f.repo.join(".env"), "API_TOKEN=sample-value\n").unwrap();
    assert_eq!(
        f.grep("claude-code", json!({"pattern": "API", "glob": "src/*.rs"})),
        "allow"
    );
    // ripgrep may match a path-shaped glob from an ancestor of the root, and
    // it drops a glob that starts with `#` as a comment.
    for glob in ["*/.env", "**/.env", "#src/*.rs"] {
        assert_ne!(
            f.grep("claude-code", json!({"pattern": "API", "glob": glob})),
            "allow",
            "{glob}"
        );
    }
}

#[test]
fn a_path_shaped_grep_glob_overrides_ignore_files_like_ripgrep() {
    let f = Fixture::new("ignored-secret");
    fs::write(f.repo.join(".env"), "API_TOKEN=sample-value\n").unwrap();
    fs::write(f.repo.join(".gitignore"), ".env\nconfig/.env\n").unwrap();
    // An inclusion that can select the ignored secret from any reading of
    // the match base keeps its review, and one that cannot is proven.
    for glob in ["**/.env", "*/.env", "**/.{env,npmrc}"] {
        assert_ne!(
            f.grep("claude-code", json!({"pattern": "API", "glob": glob})),
            "allow",
            "{glob} searches the gitignored secret in ripgrep"
        );
    }
    assert_eq!(
        f.grep("claude-code", json!({"pattern": "API", "glob": "src/*.rs"})),
        "allow"
    );
}
