#![cfg(unix)]
//! `grep -rn NAME ../other/src --include=*.test.*` searches a clean tree beside
//! the working directory. The same search with no include was allowed, yet the
//! include, which only narrows what grep opens, sent it to review: a glob
//! whose second wildcard BSD grep may match across a separator is one the
//! include proof does not model.
use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use serde_json::json;
use std::path::{Path, PathBuf};

struct FixtureDirectory(PathBuf);

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write(path: PathBuf, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

fn allowed(harness: &str, command: &str, home: &Path, cwd: &Path) -> bool {
    let result = evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &json!({"toolName": "Bash", "toolInput": {"command": command}}),
        None,
        None,
        home.to_str(),
        cwd.to_str(),
    );
    result.minimum_action == "allow"
}

#[test]
fn an_include_over_a_clean_sibling_tree_reads_like_the_search_without_it() {
    let nonce = crate::unique_nanos::unique_nanos();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/grep-include-outside-tree")
        .join(format!("tree-{}-{nonce}", std::process::id()));
    let _fixture = FixtureDirectory(root.clone());
    for (path, text) in [
        ("home/one/README.md", "ordinary"),
        ("home/other/src/call/card.test.tsx", "serverName"),
        ("home/other/src/call/card.tsx", "serverName"),
        ("home/keys/src/call/card.test.tsx", "serverName"),
        ("home/keys/src/call/.env.test.local", "TOKEN=ordinary"),
    ] {
        write(root.join(path), text);
    }
    let root = std::fs::canonicalize(root).unwrap();
    let home = root.join("home");
    let cwd = home.join("one");
    let other = home.join("other/src/call");
    let keys = home.join("keys/src/call");
    for harness in ["claude-code", "codex", "omp", "qoder"] {
        for command in [
            format!("grep -rn serverName {}", other.display()),
            format!("grep -rn serverName {} --include=*.test.*", other.display()),
            format!(
                "grep -rn serverName {} --include='*.test.*'",
                other.display()
            ),
        ] {
            assert!(
                allowed(harness, &command, &home, &cwd),
                "{harness}: {command}"
            );
        }
        for command in [
            // The include selects the credential file, and the walk meets it.
            format!("grep -rn TOKEN {} --include=*.test.*", keys.display()),
            format!("grep -rn TOKEN {}", keys.display()),
            // `-R` follows links the walk does not.
            format!("grep -Rn serverName {} --include=*.test.*", other.display()),
        ] {
            assert!(
                !allowed(harness, &command, &home, &cwd),
                "{harness}: {command}"
            );
        }
    }
}
