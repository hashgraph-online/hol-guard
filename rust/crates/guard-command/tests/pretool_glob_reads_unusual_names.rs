#![cfg(unix)]
//! A reader's glob over a folder that also holds a file whose name has a
//! space or a non-ASCII letter: `cat src/*.ts` beside `path with spaces.ts`,
//! or `for f in src/s*.ts; do cat "$f"; done` beside `café.ts`.
//!
//! One such name used to send the whole read to review, even when the
//! pattern could not match it. Now a non-ASCII name is screened like any
//! other match whenever some locale could match it and skipped when none
//! can, and a name with a space is admitted when every field an unquoted
//! `$f` would split it into is a read of its own. A field that names a key
//! or an option, and a matched key file, keep their review.

use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::json;
use std::path::{Path, PathBuf};

fn action(harness: &str, command: &str, home: &Path, cwd: &Path) -> String {
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: "/usr/bin:/bin".to_owned(),
        environment_digest: "0".repeat(64),
        home: Some(home.to_str().unwrap().to_owned()),
        ..Default::default()
    };
    evaluate_pre_tool_envelope_with_execution_context(
        harness,
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        None,
        None,
        PathContext {
            home_dir: home.to_str(),
            cwd: cwd.to_str(),
            ..PathContext::default()
        },
        Some(&environment),
    )
    .minimum_action
}

fn fixture() -> PathBuf {
    let nonce = crate::unique_nanos::unique_nanos();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/glob-reads-unusual-names")
        .join(format!("fixture-{}-{nonce}", std::process::id()));
    for directory in ["work/app/src", "work/app/docs", "work/app/packages/core"] {
        std::fs::create_dir_all(root.join(directory)).unwrap();
    }
    std::fs::create_dir_all(root.join("work/app/packages/web app")).unwrap();
    for (file, text) in [
        ("work/app/src/settings.ts", "export const retries = 3;\n"),
        ("work/app/src/index.ts", "export {};\n"),
        ("work/app/src/path with spaces.ts", "export {};\n"),
        ("work/app/src/caf\u{e9}.ts", "export {};\n"),
        ("work/app/docs/Meeting notes.md", "Agenda\n"),
        ("work/app/docs/r\u{e9}sum\u{e9}.md", "Summary\n"),
        ("work/app/packages/core/README.md", "# core\n"),
        ("work/app/packages/web app/README.md", "# web\n"),
    ] {
        std::fs::write(root.join(file), text).unwrap();
    }
    let root = std::fs::canonicalize(root).unwrap();
    let status = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(root.join("work/app"))
        .env("HOME", &root)
        .status()
        .unwrap();
    assert!(status.success());
    root
}

const HARNESSES: [&str; 3] = ["claude-code", "codex", "omp"];

#[test]
fn globs_over_spaced_and_non_ascii_names_are_proven() {
    let home = fixture();
    let app = home.join("work/app");
    for harness in HARNESSES {
        for command in [
            "for f in src/s*.ts; do cat \"$f\"; done",
            "for f in src/*.ts; do wc -l \"$f\"; done",
            "for f in src/*.ts; do cat $f; done",
            "cat src/*.ts",
            "wc -l src/*.ts",
            "head -5 docs/*.md",
            "cat docs/r*.md",
            "cat packages/*/README.md",
        ] {
            assert_eq!(
                action(harness, command, &home, &app),
                "allow",
                "{harness}: {command}"
            );
        }
    }
}

#[test]
fn a_split_field_or_match_that_reads_a_key_keeps_its_review() {
    let home = fixture();
    let app = home.join("work/app");
    std::fs::write(app.join("id_rsa"), "synthetic\n").unwrap();
    std::fs::write(app.join("src/a id_rsa b.ts"), "export {};\n").unwrap();
    std::fs::write(app.join("docs/a -n.md"), "notes\n").unwrap();
    std::fs::write(app.join("docs/cl\u{e9}.pem"), "synthetic\n").unwrap();
    for harness in HARNESSES {
        for command in [
            "cat src/*.ts",
            "for f in src/*.ts; do cat $f; done",
            "cat docs/*.md",
            "cat docs/cl*",
        ] {
            assert_ne!(
                action(harness, command, &home, &app),
                "allow",
                "{harness}: {command}"
            );
        }
    }
}
