use serde_json::json;
use std::os::unix::fs::{symlink, PermissionsExt};

const ID: &str = "00000000-1111-2222-3333-444444444444";
const PATCH: &str = "[local://checks.md#BEEF]\nPUT >2:\n+completed\n";

#[test]
fn only_the_active_sessions_existing_note_passes() {
    let temp = tempfile::tempdir_in("/tmp").unwrap();
    let home = temp.path().canonicalize().unwrap();
    let workspace = home.join("project");
    let dir = home.join(format!(".omp/agent/sessions/-project/2026-01-01_{ID}"));
    let folder = dir.join("local");
    let note = folder.join("checks.md");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(dir.with_extension("jsonl"), "{}\n").unwrap();
    std::fs::create_dir(&workspace).unwrap();
    let review = |payload: &serde_json::Value| {
        crate::pretool::evaluate_pre_tool_envelope_with_context(
            "omp",
            "PreToolUse",
            payload,
            None,
            None,
            home.to_str(),
            workspace.to_str(),
        )
    };
    let mut payload = json!({
        "hook_event_name": "PreToolUse", "session_id": ID,
        "tool_name": "edit", "guard_omp_artifacts": dir,
        "tool_input": {"input": PATCH, "path": "local://checks.md", "paths": ["local://checks.md"]}
    });
    let held = |value: &serde_json::Value| assert_ne!(review(value).minimum_action, "allow");
    held(&payload);
    std::fs::write(&note, "one\ntwo\n").unwrap();
    let result = review(&payload);
    assert_eq!(
        result.reason_code, "native_exact_safe_file_write",
        "{}",
        result.reason
    );
    assert_eq!(result.minimum_action, "allow");
    payload["tool_input"] = json!({"input": PATCH});
    assert_eq!(review(&payload).minimum_action, "allow");
    let mut inline = payload.clone();
    inline["tool_input"] =
        json!({"input": "[local://checks.md#1F93]\nPUT 1: - [ ] unit tests\n+ - [x] unit tests"});
    let result = review(&inline);
    assert_eq!(
        result.reason_code, "native_exact_safe_file_write",
        "{}",
        result.reason
    );
    for (key, value) in [
        ("guard_omp_artifacts", json!(null)),
        ("guard_omp_artifacts", json!(workspace)),
        ("session_id", json!("other")),
        (
            "tool_input",
            json!({"input": PATCH, "path": "other.md", "paths": ["other.md"]}),
        ),
        ("tool_input", json!({"input": PATCH, "command": "other"})),
    ] {
        let mut changed = payload.clone();
        changed[key] = value;
        held(&changed);
    }
    let other = workspace.join("other.md");
    std::fs::rename(&note, &other).unwrap();
    symlink(&other, &note).unwrap();
    held(&payload);
    std::fs::remove_file(&note).unwrap();
    std::fs::hard_link(&other, &note).unwrap();
    held(&payload);
    std::fs::remove_file(&other).unwrap();
    std::fs::set_permissions(&note, std::fs::Permissions::from_mode(0o700)).unwrap();
    held(&payload);
}

#[test]
fn note_headers_do_not_expand_the_regular_path_parser() {
    for name in [
        "../a.md",
        "config.json",
        "agents.md",
        "memory.md",
        "a-plan.md",
        "a%2fb.md",
        ".a.md",
        "a.md:1",
    ] {
        assert!(super::header(&PATCH.replace("checks.md", name)).is_none());
    }
    for extra in ["[src/a.ts#BEEF]\nPUT >1:\n+x", "MV b.md", "REM", "PUT >3:"] {
        assert!(super::header(&format!("{PATCH}{extra}")).is_none());
    }
    for extra in [
        " [src/a.ts#BEEF]",
        "*** Abort",
        "  MV: b.md",
        "\u{b6}a.md",
        "+x\u{2028}y",
    ] {
        assert!(
            super::header(&format!("{PATCH}{extra}")).is_none(),
            "{extra:?}"
        );
    }
    assert!(super::header(&PATCH.replace("#BEEF", "")).is_none());
    assert!(super::header(&PATCH.replace("#BEEF", "#XYZ1")).is_none());
}

#[test]
fn rows_that_stay_in_the_note_keep_the_note_proof() {
    // `PUT 1: old` is not a header to Oh My Pi (text follows the colon), so
    // it is either note text or an edit Oh My Pi refuses; it names no file.
    let patch = "[local://checks.md#1F93]\nPUT 1: - [ ] unit tests\n+ - [x] unit tests";
    assert_eq!(super::header(patch), Some("local://checks.md"));
    for body in [
        "PUT 1:\n- [ ] old\n+ - [x] new",
        "PUT 1:\n+new\nREMINDER text",
        "PUT 1-2\n+x",
    ] {
        let patch = format!("[local://checks.md#1F93]\n{body}");
        assert_eq!(super::header(&patch), Some("local://checks.md"), "{body:?}");
    }
    // Still an edit: at least one `+` row.
    assert!(super::header("[local://checks.md#1F93]\nPUT 1: - [ ] unit tests").is_none());
}
