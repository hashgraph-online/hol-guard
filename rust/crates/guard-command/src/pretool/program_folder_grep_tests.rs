#![cfg(unix)]

//! A Grep tool search over a repository that commits test vectors under a
//! program folder named for credentials, such as `testdata/secrets_cli/`.

use guard_contracts::GuardExecutionEnvironmentV1;
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);
const UNIX_PATH: &str = "/usr/bin:/bin";
const VECTORS: &str = "crates/tool/testdata/secrets_cli/secrets_cli_vectors.json";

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
                "guard-program-grep-{name}-{}-{nonce}",
                std::process::id()
            ));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home");
        let repo = home.join("vector-tool");
        let vectors = repo.join(VECTORS);
        fs::create_dir_all(vectors.parent().unwrap()).unwrap();
        fs::create_dir_all(repo.join("crates/tool/src")).unwrap();
        fs::write(repo.join("README.md"), "# vector tool\n").unwrap();
        fs::write(
            repo.join("crates/tool/src/lib.rs"),
            "pub fn parse_vectors() -> usize { 0 }\n",
        )
        .unwrap();
        // Built at run time so no scanner reads a token-shaped literal here.
        let value = format!("ghp_{}", "Zq3W".repeat(9));
        fs::write(
            &vectors,
            format!("{{\"cases\": [{{\"input\": \"{value}\", \"expect\": \"redacted\"}}]}}\n"),
        )
        .unwrap();
        for args in [&["init", "-q"][..], &["add", "-A"][..]] {
            let status = Command::new("git")
                .args(["-c", "init.defaultBranch=main"])
                .args(args)
                .current_dir(&repo)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .status()
                .unwrap();
            assert!(status.success());
        }
        Self {
            root: fs::canonicalize(&root).unwrap(),
            home: fs::canonicalize(&home).unwrap(),
            repo: fs::canonicalize(&repo).unwrap(),
        }
    }

    fn grep(&self, harness: &str, pattern: &str, path: &str) -> String {
        let env = GuardExecutionEnvironmentV1 {
            home: Some(self.home.to_string_lossy().into_owned()),
            path: UNIX_PATH.to_owned(),
            environment_digest: "0".repeat(64),
            environment_names: vec!["HOME".to_owned(), "PATH".to_owned()],
            ..Default::default()
        };
        let controls = crate::pretool::workspace_contained_tests::controls();
        let path = self.repo.join(path);
        // Oh My Pi names its tool `grep` and has no output modes.
        let (tool, input) = if harness == "omp" {
            (
                "grep",
                json!({"pattern": pattern, "path": path.to_string_lossy()}),
            )
        } else {
            (
                "Grep",
                json!({
                    "pattern": pattern,
                    "path": path.to_string_lossy(),
                    "output_mode": "files_with_matches",
                }),
            )
        };
        crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
            harness,
            "PreToolUse",
            &json!({
                "hook_event_name": "PreToolUse",
                "tool_name": tool,
                "tool_input": input,
                "cwd": self.repo.to_string_lossy(),
            }),
            Some(&controls),
            None,
            crate::pretool::PathContext {
                home_dir: self.home.to_str(),
                cwd: self.repo.to_str(),
                ..Default::default()
            },
            Some(&env),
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
fn a_grep_clears_committed_vectors_in_a_program_folder_its_pattern_misses() {
    let f = Fixture::new("clear");
    for harness in ["claude-code", "qoder", "omp"] {
        for path in ["", "crates", "crates/tool", "crates/tool/testdata"] {
            assert_eq!(
                f.grep(harness, "parse_vectors", path),
                "allow",
                "{harness} {path:?}"
            );
        }
    }
}

#[test]
fn a_grep_whose_pattern_reaches_the_vectors_keeps_its_review() {
    let f = Fixture::new("hold");
    for harness in ["claude-code", "qoder", "omp"] {
        for pattern in ["ghp_", "redacted", "cases"] {
            assert_ne!(f.grep(harness, pattern, ""), "allow", "{harness} {pattern}");
        }
    }
}
