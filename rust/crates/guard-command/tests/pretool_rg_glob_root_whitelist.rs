//! The shell expands a glob root before `rg` starts, so `rg` walks only what
//! the glob matched. A `!` rule that re-includes a hidden file elsewhere under
//! the glob's directory says nothing about `rg needle tests/unit-*`, which
//! hands `rg` those test files and never the fixture that holds the hidden
//! one. A glob that matches the directory holding it keeps the review.

use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    root: PathBuf,
    repository: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn write(path: PathBuf, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

/// A repository whose `.gitignore` re-includes a hidden file in a test
/// fixture, next to plain test files and source.
fn fixture() -> Fixture {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target");
    let root = base.join("pretool-rg-glob-root-whitelist").join(format!(
        "home-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&root).unwrap();
    let root = std::fs::canonicalize(root).unwrap();
    let repository = root.join("home/app");
    std::fs::create_dir_all(repository.join(".git/info")).unwrap();
    for (file, text) in [
        (".gitignore", ".env*\n!tests/fixtures/kit/.env.local\n"),
        ("src/lib/stage.ts", "export const stage = 1;\n"),
        ("tests/unit-stage.test.ts", "test('stage');\n"),
        ("tests/unit-limit.test.ts", "test('limit');\n"),
        ("tests/fixtures/kit/.env.local", "KEY=synthetic\n"),
    ] {
        write(repository.join(file), text);
    }
    Fixture { root, repository }
}

fn action(fixture: &Fixture, command: &str) -> String {
    let home = fixture.root.join("home");
    evaluate_pre_tool_envelope_with_context(
        "claude-code",
        "PreToolUse",
        &json!({"tool_name": "Bash", "tool_input": {"command": command}}),
        None,
        None,
        home.to_str(),
        fixture.repository.to_str(),
    )
    .minimum_action
}

#[test]
fn a_glob_root_that_matches_only_plain_files_is_searched_without_review() {
    let fixture = fixture();
    for command in [
        "rg -n stage src/lib tests/unit-*",
        "rg -n stage tests/unit-*.test.ts",
        // A case-sensitive shell may drop the glob, but `src/lib` stays, so
        // rg never falls back to its working directory.
        "rg -n stage src/lib tests/UNIT-*",
    ] {
        assert_eq!(action(&fixture, command), "allow", "{command}");
    }
}

#[test]
fn a_glob_root_that_reaches_the_re_included_file_keeps_its_review() {
    let fixture = fixture();
    for command in [
        "rg -n stage tests/*",
        "rg -n stage tests/fix*",
        "rg -n stage tests",
        // Under `nullglob` an empty glob vanishes and rg walks the cwd.
        "rg -n stage tests/none-*",
        // Case folding matches the unit files, but a case-sensitive shell
        // matches nothing and rg again walks the cwd.
        "rg -n stage tests/UNIT-*",
        // A `../` scope folds case in both lists, so the shell may still
        // match nothing.
        "rg -n stage ../app/tests/UNIT-*",
        // A glob the expansion refuses can match nothing just the same. Its
        // `src` prefix holds no re-included file, so only the cwd proof
        // catches the walk rg falls back to.
        "rg -n stage src/[x]*",
    ] {
        assert_ne!(action(&fixture, command), "allow", "{command}");
    }
}
