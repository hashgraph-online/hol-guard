//! A search widened past ignore rules keeps its review: a hidden file an
//! ignore rule puts back in reach may hold a secret the sandbox does not list.
use crate::pretool::workspace_contained_tests::{host, reason, workspace, CONTAINED};
use std::path::PathBuf;

/// Removes a fixture workspace even when its test panics.
struct Cleanup(PathBuf);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_search_widened_past_ignore_rules_keeps_its_review() {
    let ws = workspace("search-widening", true);
    let _cleanup = Cleanup(ws.clone());
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(ws.join(".gitignore"), ".env*\n").unwrap();
    std::fs::write(ws.join("src/.gitignore"), "!.env.test.ts\n").unwrap();
    std::fs::write(ws.join("src/.env.test.ts"), "KEY=SYNTHETIC_MARKER_ONLY\n").unwrap();
    std::fs::write(ws.join("src/app.ts"), "export const KEY = 1;\n").unwrap();
    for command in [
        "rg -n KEY --glob '**'",
        "rg -n KEY src --glob 'src/*.ts'",
        "rg -n KEY --context-separator -- --iglob '*.TS'",
        "rg -n KEY -g'*.ts'",
        "rg -nuu KEY",
        "rg -n --hidden KEY",
        "rg -n --no-ignore-vcs KEY",
    ] {
        assert_ne!(reason("omp", command, &ws, true), CONTAINED, "{command}");
    }
}

#[test]
fn an_inclusion_glob_that_brings_back_no_hidden_file_still_runs_contained() {
    let ws = workspace("search-widening-plain", true);
    let _cleanup = Cleanup(ws.clone());
    for directory in ["src", "docs", ".github/workflows"] {
        std::fs::create_dir_all(ws.join(directory)).unwrap();
    }
    std::fs::write(ws.join(".gitignore"), "output\n").unwrap();
    std::fs::write(ws.join(".env"), "KEY=SYNTHETIC_MARKER_ONLY\n").unwrap();
    std::fs::write(ws.join("README.md"), "# TODO\n").unwrap();
    std::fs::write(ws.join("docs/guide.md"), "TODO\n").unwrap();
    std::fs::write(ws.join("src/app.ts"), "export const route = 1;\n").unwrap();
    std::fs::write(ws.join(".github/workflows/ci.yml"), "on: push # TODO\n").unwrap();
    for command in [
        "rg --files -g 'README.md' -g 'src/**' -g '*settings*'",
        "rg --files -g '**/docs/**' -g '!output'",
        "rg --files -g '**/*.md'",
        "rg -n \"TODO\" -g '**/*.{md,yml}' .",
        "rg -n route --glob 'src/**'",
    ] {
        let contained = reason("omp", command, &ws, true) == CONTAINED;
        assert_eq!(contained, host(), "{command}");
    }
}

#[test]
fn an_inclusion_glob_naming_a_hidden_directory_keeps_its_review() {
    let ws = workspace("search-widening-hidden-dir", true);
    let _cleanup = Cleanup(ws.clone());
    std::fs::create_dir_all(ws.join("src/.local")).unwrap();
    std::fs::write(ws.join("src/app.ts"), "export const KEY = 1;\n").unwrap();
    std::fs::write(
        ws.join("src/.local/settings.ts"),
        "KEY=SYNTHETIC_MARKER_ONLY\n",
    )
    .unwrap();
    for command in ["rg -n KEY -g 'src/**'", "rg -n KEY --glob '**/*.ts'"] {
        let expected_contained = host() && command.ends_with("'**/*.ts'");
        assert_eq!(
            reason("omp", command, &ws, true) == CONTAINED,
            expected_contained,
            "{command}"
        );
    }
}

#[test]
fn the_widening_walk_answers_inside_the_hook_deadline() {
    // Containment runs after the reading that decided the command has closed
    // its submission. The widening walk ran there with no clock, twice, and
    // over a large checkout the hook failed with nothing to approve.
    let ws = workspace("search-widening-clock", true);
    let _cleanup = Cleanup(ws.clone());
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(ws.join("src/app.ts"), "export const route = 1;\n").unwrap();
    let controls = crate::pretool::workspace_contained_tests::controls();
    let _ = crate::pretool::search::take_walks();
    let result = crate::pretool::evaluate_pre_tool_envelope_with_context(
        "omp",
        "PreToolUse",
        &serde_json::json!({"tool_name": "bash", "tool_input": {"command": "rg -n route --glob 'src/**'"}}),
        Some(&controls),
        Some(std::time::Instant::now() + std::time::Duration::from_secs(60)),
        Some("/Users/nobody"),
        ws.to_str(),
    );
    assert_eq!(result.reason_code == CONTAINED, host());
    let walks: Vec<String> = crate::pretool::search::take_walks()
        .into_iter()
        .filter(|walk| walk.starts_with("rg-widening-walk"))
        .collect();
    // Only the Unix sandbox asks for the widened walk.
    assert_eq!(!walks.is_empty(), host());
    assert!(
        walks
            .iter()
            .all(|walk| walk.starts_with("rg-widening-walk-clocked ")),
        "{walks:?}"
    );
}
