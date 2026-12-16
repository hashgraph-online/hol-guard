//! An Oh My Pi `read` of a file that is not there yet, named by a path whose
//! only colon belongs to the path itself: the drive of
//! `C:/work/docs/change-2.md` on Windows, or a directory such as `notes:v2`
//! elsewhere. The read parser split at that colon and took the rest of the
//! path for a selector, which held a digit and so looked like a line window,
//! and the read went to review. No selector holds a path separator, so the
//! path is now judged as the missing file it names.

use serde_json::json;
use std::path::Path;

use crate::git_helper_fixture as fixture;

fn evaluate(input: serde_json::Value, home: &Path, workspace: &Path) -> (String, String) {
    let result = fixture::evaluate_pre_tool_envelope_with_context(
        "omp",
        "PreToolUse",
        &input,
        None,
        None,
        Some(home.to_str().unwrap()),
        workspace.to_str(),
    );
    (result.minimum_action, result.reason_code)
}

fn read(path: &str, home: &Path, workspace: &Path) -> (String, String) {
    evaluate(
        json!({"tool_name": "read", "tool_input": {"path": path}}),
        home,
        workspace,
    )
}

fn with_workspace(check: impl FnOnce(&Path, &Path)) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/omp-read-path-colon")
        .join(format!(
            "{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
    let _cleanup = fixture::FixtureCleanup(root.clone());
    std::fs::create_dir_all(&root).unwrap();
    let canonical_root = std::fs::canonicalize(&root).unwrap();
    let spelling = canonical_root.to_str().unwrap();
    let root = std::path::PathBuf::from(spelling.strip_prefix(r"\\?\").unwrap_or(spelling));
    let home = root.join("home");
    let workspace = home.join("project");
    std::fs::create_dir_all(workspace.join("docs")).unwrap();
    std::fs::write(workspace.join("docs/plan-1.md"), "plan\n").unwrap();
    check(&home, &workspace);
}

#[test]
fn a_colon_inside_the_path_is_no_selector() {
    with_workspace(check_colon);
}

fn check_colon(home: &Path, workspace: &Path) {
    let forward = workspace.to_str().unwrap().replace('\\', "/");
    // A missing file is the missing path it names, never a selector: the
    // drive spelling and a directory holding a colon are judged as the same
    // read without one.
    let missing = read(&format!("{forward}/docs/change-2.md"), home, workspace);
    assert_ne!(missing.1, "native_unsupported_omp_read_selector");
    if cfg!(unix) {
        std::fs::create_dir_all(workspace.join("notes:v2")).unwrap();
        let spelled = read(&format!("{forward}/notes:v2/change-2.md"), home, workspace);
        assert_eq!(spelled, missing);
        let relative = read("notes:v2/change-2.md", home, workspace);
        assert_eq!(relative, read("docs/change-2.md", home, workspace));
    }
    for path in [
        format!("{forward}/docs/plan-1.md"),
        format!("{forward}/docs/plan-1.md:1-20"),
        "docs/plan-1.md:3".to_owned(),
    ] {
        let (action, reason) = read(&path, home, workspace);
        assert_eq!(action, "allow", "{path}: {reason}");
    }
    // A key file with a line window, and a missing path that climbs out of
    // the workspace, keep their review.
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    std::fs::write(home.join(".ssh/id_ed25519"), "synthetic\n").unwrap();
    let home_forward = home.to_str().unwrap().replace('\\', "/");
    for path in [
        format!("{home_forward}/.ssh/id_ed25519:1-5"),
        "../outside-3/notes.md:4".to_owned(),
    ] {
        let (action, reason) = read(&path, home, workspace);
        assert_ne!(action, "allow", "{path}: {reason}");
    }
}

#[test]
fn conflict_scans_require_an_ordinary_file() {
    with_workspace(|home, workspace| {
        let forward = workspace.to_str().unwrap().replace('\\', "/");
        for path in [
            format!("{forward}/docs/plan-1.md:conflicts"),
            "docs/plan-1.md:CONFLICTS".to_owned(),
            "docs/plan-1.md:conflicts; docs/plan-1.md:1-3".to_owned(),
        ] {
            let (action, reason) = read(&path, home, workspace);
            assert_eq!(action, "allow", "{path}: {reason}");
            assert_eq!(reason, "native_exact_safe_file_read");
        }
        std::fs::write(workspace.join(".env"), "synthetic\n").unwrap();
        for path in [
            ".env:conflicts",
            "docs:conflicts",
            "docs/plan-1.md:raw:conflicts",
            "docs/plan-1.md:conflicts:raw",
            "docs/plan-1.md:conflicts; .env:conflicts",
            "docs/../docs/plan-1.md:conflicts",
        ] {
            let (action, reason) = read(path, home, workspace);
            assert_ne!(action, "allow", "{path}: {reason}");
        }
        for (path, permitted) in [
            ("docs/plan-1.md:conflicts", true),
            (".env:conflicts", false),
        ] {
            let (action, reason) = evaluate(
                json!({"tool_name":"grep","tool_input":{"path":path,"pattern":"plan"}}),
                home,
                workspace,
            );
            assert_eq!(action == "allow", permitted, "{path}: {reason}");
        }
        #[cfg(unix)]
        {
            let link = workspace.join("docs/plan-1.md:conflicts");
            std::os::unix::fs::symlink(workspace.join(".env"), &link).unwrap();
            assert_ne!(read("docs/plan-1.md:conflicts", home, workspace).0, "allow");
        }
    });
}
