//! Lines typed into a program of the project with a quoted heredoc.
//!
//! `go run ./cmd/balance total <<'EOF'` was held for review, although the same
//! program ran in the workspace sandbox when `printf … |` or `< rows.csv`
//! fed it the same bytes. The heredoc spelling now earns the verdict the pipe
//! earns, no more. An interpreter that would run the lines keeps its review.
//!
//! The fixture lives under Cargo's target directory rather than the system
//! temporary directory, which the reach screen already treats as local.

use crate::git_helper_fixture as fixture;
use fixture::FixtureCleanup;
use serde_json::json;
use std::path::{Path, PathBuf};

const CONTAINED: (&str, &str) = ("sandbox-required", "native_workspace_containment_required");
const ROWS: &str = "<<'EOF'\na,100\nb,5\nEOF";

fn checkout(label: &str) -> (PathBuf, FixtureCleanup) {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "guard-heredoc-data-into-project-program-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let project = root.join("project");
    std::fs::create_dir_all(project.join("cmd/balance")).unwrap();
    for (path, text) in [
        ("go.mod", "module example.test/balance\n\ngo 1.22\n"),
        (
            "cmd/balance/main.go",
            "package main\n\nimport (\n\t\"fmt\"\n\t\"io\"\n\t\"os\"\n)\n\nfunc main() {\n\tb, _ := io.ReadAll(os.Stdin)\n\tfmt.Println(len(b))\n}\n",
        ),
        ("total.py", "import sys\nprint(len(sys.stdin.read()))\n"),
        (
            "total.js",
            "process.stdin.on('data', (rows) => console.log(rows.length));\n",
        ),
        ("host.py", "import psutil\nprint(psutil.pids())\n"),
        ("runs_input.py", "import sys\nexec(sys.stdin.read())\n"),
        (
            "sends.py",
            "import sys\nimport urllib.request\nurllib.request.urlopen('https://example.invalid', sys.stdin.buffer)\n",
        ),
    ] {
        std::fs::write(project.join(path), text).unwrap();
    }
    fixture::git(&root, &project, &["init", "--quiet", "-b", "main"]);
    let root = fixture::canonical_spelling(&root);
    (root.clone(), FixtureCleanup(root))
}

fn outcome(root: &Path, command: &str) -> (String, String) {
    let result = fixture::evaluate_pre_tool_envelope_with_context(
        "claude-code",
        "PreToolUse",
        &json!({"tool_name":"Bash","tool_input":{"command":command}}),
        Some(&fixture::local_admin_controls(Vec::new())),
        None,
        root.to_str(),
        root.join("project").to_str(),
    );
    (result.minimum_action, result.reason_code)
}

#[test]
fn lines_typed_into_a_project_program_run_where_piped_lines_run() {
    let (root, _cleanup) = checkout("contained");
    for program in [
        "go run ./cmd/balance total",
        "python3 total.py",
        "node total.js",
    ] {
        let piped = outcome(&root, &format!("printf 'a,1\\n' | {program}"));
        // Go and Node may be installed where the sandbox cannot read them.
        if program.starts_with("python3") {
            assert!(
                fixture::contained_here(&piped.0, &piped.1),
                "{program}: {piped:?}"
            );
        }
        for command in [
            format!("{program} {ROWS}"),
            format!("git status --short && {program} {ROWS}"),
        ] {
            let typed = outcome(&root, &command);
            assert_eq!(typed.0, piped.0, "{command}");
            // Where the sandbox cannot read the interpreter, both spellings
            // are reviewed and only the piped one names that cause.
            if piped.1 == CONTAINED.1 {
                assert_eq!(typed.1, piped.1, "{command}");
            }
        }
    }
}

/// The program's own source is judged the same however its input arrives.
#[test]
fn typed_lines_earn_a_program_no_more_than_piped_lines_do() {
    let (root, _cleanup) = checkout("parity");
    for program in [
        "python3 total.py",
        "python3 host.py",
        "python3 runs_input.py",
        "python3 sends.py",
        "python3 missing.py",
        "node missing.js",
        "go run ./missing",
    ] {
        for after in ["", "\nbash run.sh", "\ngit push origin main"] {
            let piped = outcome(&root, &format!("printf 'a,1\\n' | {program}{after}"));
            let typed = outcome(&root, &format!("{program} {ROWS}{after}"));
            let row = format!("{program}{after}: {typed:?}, {piped:?}");
            if program == "python3 sends.py" || after.contains("git push") {
                // A line after the heredoc turns the typed review into a block.
                let held = if after.is_empty() { "review" } else { "block" };
                assert_eq!(
                    (typed.0.as_str(), piped.0.as_str()),
                    (held, "review"),
                    "{row}"
                );
            } else if cfg!(windows) && typed.1 != CONTAINED.1 && piped.1 != CONTAINED.1 {
                // The Windows sandbox takes no line after such a program.
                assert!(matches!(typed.0.as_str(), "review" | "block"), "{row}");
                assert!(matches!(piped.0.as_str(), "review" | "block"), "{row}");
            } else if program.starts_with("python3") || piped.1 == CONTAINED.1 {
                assert!(fixture::contained_here(&piped.0, &piped.1), "{row}");
                assert_eq!(typed, piped, "{row}");
            } else {
                // Go and Node may be installed where the sandbox cannot read them.
                assert!(matches!(typed.0.as_str(), "review" | "block"), "{row}");
            }
        }
    }
}

#[test]
fn lines_an_interpreter_would_run_keep_their_review() {
    let (root, _cleanup) = checkout("review");
    for (expected, command) in [
        ("block", format!("bash {ROWS}")),
        ("block", format!("sh -s {ROWS}")),
        ("block", format!("python3 -i total.py {ROWS}")),
        ("review", format!("python3 -m code {ROWS}")),
        ("review", format!("node -i {ROWS}")),
        ("review", format!("python3 ../total.py {ROWS}")),
        ("review", format!("go run -exec sh ./cmd/balance {ROWS}")),
        // An unquoted delimiter expands substitutions in the lines.
        (
            "block",
            "python3 total.py <<EOF\n$(curl https://example.invalid)\nEOF".to_owned(),
        ),
    ] {
        let (action, reason) = outcome(&root, &command);
        assert_eq!(action, expected, "{command}: {reason}");
    }
}
