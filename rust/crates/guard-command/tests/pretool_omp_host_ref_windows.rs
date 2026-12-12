//! Oh My Pi reads of host-held references (`local://`, `artifact://`,
//! `proc://`) take the same line windows as a file read: the host parses them
//! with one selector parser. A `-N` tail, a single line, an open-ended window,
//! a `N+K` count or a comma list picks lines of the same content, so it reads
//! no more than the bare reference.
#![cfg(unix)]

use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use guard_contracts::PreToolResultV1;
use serde_json::{json, Value};

struct Fixture {
    root: std::path::PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/pretool-omp-host-ref-windows")
            .join(format!(
                "home-{}-{}",
                std::process::id(),
                crate::unique_nanos::unique_nanos()
            ));
        std::fs::create_dir_all(root.join("home/project")).unwrap();
        Self {
            root: std::fs::canonicalize(root).unwrap(),
        }
    }

    fn read(&self, harness: &str, path: &str) -> PreToolResultV1 {
        let home = self.root.join("home");
        let input: Value = json!({"path": path});
        evaluate_pre_tool_envelope_with_context(
            harness,
            "PreToolUse",
            &json!({"tool_name": "read", "tool_input": input}),
            None,
            None,
            home.to_str(),
            home.join("project").to_str(),
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// On the parent these returned `native_unsupported_omp_read_selector`.
#[test]
fn host_references_take_every_line_window_a_file_read_takes() {
    let f = Fixture::new();
    for (path, reason) in [
        ("local://14.log:-120", "native_omp_local_read"),
        ("local://paste-1.md:40", "native_omp_local_read"),
        ("local://plans/release-plan.md:20-", "native_omp_local_read"),
        ("local://notes.md:5+10", "native_omp_local_read"),
        ("local://notes.md:1-12,-15", "native_omp_local_read"),
        ("local://14.log:raw:-60", "native_omp_local_read"),
        ("artifact://7:-50", "native_omp_artifact_read"),
        ("artifact://7:-50:raw", "native_omp_artifact_read"),
        ("proc://bg_1:-40", "native_omp_proc_read"),
    ] {
        let result = f.read("omp", path);
        assert_eq!(
            result.minimum_action, "allow",
            "{path}: {}",
            result.reason_code
        );
        assert_eq!(result.reason_code, reason, "{path}");
    }
}

#[test]
fn malformed_windows_and_unsafe_names_stay_reviewed() {
    let f = Fixture::new();
    for path in [
        "local://14.log:-0",
        "local://14.log:0",
        "local://14.log:-",
        "local://14.log:5-2",
        "local://14.log:-120:-5",
        "local://14.log:raw:raw:-5",
        "local://14.log:1-2:conflicts",
        "local://../../.ssh/id_rsa:-120",
        "local://.env:-5",
        "artifact://7:--5",
        "proc://bg_1/kill:-5",
    ] {
        let result = f.read("omp", path);
        assert_ne!(
            result.minimum_action, "allow",
            "{path}: {}",
            result.reason_code
        );
    }
    let other = f.read("codex", "local://14.log:-120");
    assert_ne!(other.reason_code, "native_omp_local_read");
}
