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
                "guard-glob-brace-{name}-{}-{nonce}",
                std::process::id()
            ));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home");
        let repo = home.join("sample-app");
        for dir in ["src/widgets", "tests/unit", "docs"] {
            fs::create_dir_all(repo.join(dir)).unwrap();
        }
        for file in [
            "src/widgets/native_mode.py",
            "src/widgets/native_edge.py",
            "tests/unit/test_prompt_map.py",
            "tests/unit/test_package_list.py",
            "tests/unit/test_parity.py",
            "docs/guide.md",
        ] {
            fs::write(repo.join(file), "sample = 1\n").unwrap();
        }
        fs::create_dir_all(home.join(".ssh")).unwrap();
        fs::write(home.join(".ssh/id_sample"), "synthetic key material\n").unwrap();
        Self {
            root: fs::canonicalize(&root).unwrap(),
            home: fs::canonicalize(&home).unwrap(),
            repo: fs::canonicalize(&repo).unwrap(),
        }
    }

    fn glob(&self, harness: &str, cwd: &Path, input: serde_json::Value) -> String {
        let tool = if harness == "omp" { "glob" } else { "Glob" };
        // Oh My Pi's `glob` has no `pattern`: `path` carries the whole
        // selector, braces included.
        let input = if harness == "omp" {
            let pattern = input["pattern"].as_str().unwrap_or_default();
            let path = match input.get("path").and_then(serde_json::Value::as_str) {
                Some(folder) => format!("{folder}/{pattern}"),
                None => pattern.to_owned(),
            };
            json!({"path": path})
        } else {
            input
        };
        evaluate_pre_tool_envelope_with_context(
            harness,
            "PreToolUse",
            &json!({"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": input}),
            None,
            None,
            self.home.to_str(),
            cwd.to_str(),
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
fn a_glob_with_brace_alternatives_lists_what_each_alternative_lists() {
    let f = Fixture::new("allowed");
    let tests = f.repo.join("tests");
    let tests_path = tests.to_string_lossy().into_owned();
    for harness in ["qoder", "claude-code", "omp"] {
        for input in [
            json!({"path": tests_path, "pattern": "**/*{prompt,package,parity}*.py"}),
            json!({"pattern": "src/widgets/{native_mode,native_edge}.py"}),
            json!({"pattern": "{src,tests}/**/*.py"}),
            json!({"pattern": "**/*.{py,md}"}),
            json!({"pattern": "docs/*.{md,}"}),
        ] {
            assert_eq!(
                f.glob(harness, &f.repo, input.clone()),
                "allow",
                "{harness} {input}"
            );
        }
    }
}

#[test]
fn a_brace_alternative_that_reaches_a_credential_folder_keeps_its_review() {
    let f = Fixture::new("refused");
    let home = f.home.clone();
    for harness in ["qoder", "claude-code", "omp"] {
        // The alternative alone keeps its review, and so does every group
        // that names it, nested groups and groups without a comma.
        assert_ne!(
            f.glob(harness, &home, json!({"pattern": ".ssh/*"})),
            "allow",
            "{harness} plain"
        );
        for pattern in [
            "{sample-app/src,.ssh}/*",
            "{.ssh,sample-app/docs}/*",
            ".{ssh,cache}/*",
            "{sample-app/{src,docs},.ssh}/*",
            "{.ssh}/*",
            "sample-app/src/{a,b\\,c}.py",
        ] {
            assert_ne!(
                f.glob(harness, &home, json!({"pattern": pattern})),
                "allow",
                "{harness} {pattern}"
            );
        }
    }
}
