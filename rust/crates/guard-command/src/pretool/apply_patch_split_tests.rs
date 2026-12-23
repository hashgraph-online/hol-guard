use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static FIXTURE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A workspace with ordinary sources, an env file and agent instructions.
fn workspace() -> (PathBuf, PathBuf) {
    let nonce = FIXTURE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!("guard-patch-split-{}-{nonce}", std::process::id()));
    match std::fs::remove_dir_all(&root) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => panic!("failed to clear stale fixture {}: {error}", root.display()),
    }
    let workspace = root.join("home/project");
    std::fs::create_dir_all(workspace.join("src")).unwrap();
    std::fs::create_dir_all(workspace.join("tests")).unwrap();
    for name in ["src/core.py", "tests/test_core.py", "tests/test_more.py"] {
        std::fs::write(workspace.join(name), "value = reset(1)\n").unwrap();
    }
    std::fs::write(workspace.join("AGENTS.md"), "rules\n").unwrap();
    let root = std::fs::canonicalize(root).unwrap();
    let root = PathBuf::from(root.to_str().unwrap().trim_start_matches(r"\\?\"));
    (root.join("home"), root.join("home/project"))
}

/// An update section that renames a call on `lines` lines of `path`.
fn update(path: &str, lines: usize) -> String {
    let mut section = format!("*** Update File: {path}\n@@\n");
    for _ in 0..lines {
        section.push_str("-value = reset(1)\n+value = reset_impl(1)\n");
    }
    section
}

fn patch(sections: &[String]) -> String {
    format!("*** Begin Patch\n{}*** End Patch", sections.concat())
}

fn evaluate(command: &str, home: &Path, workspace: &Path) -> guard_contracts::PreToolResultV1 {
    super::super::evaluate_pre_tool_envelope_with_context(
        "codex",
        "PreToolUse",
        &serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "apply_patch",
            "tool_input": {"command": command},
        }),
        None,
        None,
        home.to_str(),
        workspace.to_str(),
    )
}

#[test]
fn an_oversized_rename_across_ordinary_files_is_allowed_file_by_file() {
    let (home, workspace) = workspace();
    let command = patch(&[
        update("src/core.py", 300),
        update("tests/test_core.py", 300),
        update("tests/test_more.py", 300),
    ]);
    assert!(command.len() > crate::MAX_COMMAND_BYTES);
    let result = evaluate(&command, &home, &workspace);
    assert!(super::proven(&result), "{}", result.reason_code);
}

#[test]
fn one_protected_or_unprovable_section_keeps_the_bounds_refusal() {
    let (home, workspace) = workspace();
    let big = patch(&[
        update("src/core.py", 450),
        update("tests/test_more.py", 450),
    ])
    .trim_start_matches("*** Begin Patch\n")
    .trim_end_matches("*** End Patch")
    .to_owned();
    for other in [
        update("AGENTS.md", 1),
        update(".git/config", 1),
        update("../outside.py", 1),
        "*** Delete File: AGENTS.md\n".to_owned(),
        "*** Delete File: tests/test_more.py\n+text after a delete\n".to_owned(),
        "*** Update File: tests/test_core.py\n*** Move to: tests/moved.py\n@@\n-a\n+b\n".to_owned(),
        "*** Update File: tests/test_core.py\nnot a hunk line\n".to_owned(),
    ] {
        let command = patch(&[big.clone(), other.clone()]);
        assert!(command.len() > crate::MAX_COMMAND_BYTES);
        let result = evaluate(&command, &home, &workspace);
        assert_eq!(
            result.reason_code, "native_pre_tool_bounds_exceeded",
            "{other}"
        );
        assert_ne!(result.minimum_action, "allow", "{other}");
    }
}

#[test]
fn a_single_section_past_the_bound_is_not_cut() {
    let (home, workspace) = workspace();
    let command = patch(&[update("src/core.py", 1200), update("tests/test_core.py", 1)]);
    let result = evaluate(&command, &home, &workspace);
    assert_eq!(result.reason_code, "native_pre_tool_bounds_exceeded");
}

#[test]
fn sections_keep_every_line_and_read_headers_like_the_proof() {
    let body = concat!(
        "*** Begin Patch\n",
        "*** Update File: a.py\n",
        "@@\n",
        "-x\n",
        "+  *** Add File: b.py\n",
        " *** Add File: c.py\n",
        "*** Add File: e.py\n",
        "+new\n",
        "  *** Update File: d.py\n",
        "+y\n",
        "*** End Patch\n\n",
    );
    let sections = super::sections(body).unwrap();
    assert_eq!(
        sections,
        vec![
            vec![
                "*** Update File: a.py",
                "@@",
                "-x",
                "+  *** Add File: b.py",
                " *** Add File: c.py"
            ],
            vec!["*** Add File: e.py", "+new"],
            vec!["  *** Update File: d.py", "+y"],
        ]
    );
    assert_eq!(
        super::sections("*** Begin Patch\n*** Update File: a.py\n*** End Patch\nx"),
        None
    );
    assert_eq!(
        super::sections("*** Begin Patch\nloose\n*** Update File: a.py\n*** End Patch"),
        None
    );
    let many: Vec<String> = (0..=super::MAX_PATCH_TARGETS)
        .map(|n| format!("*** Add File: f{n}\n+x\n"))
        .collect();
    assert_eq!(super::sections(&patch(&many)), None);
}

#[test]
fn only_a_plain_codex_patch_payload_is_cut() {
    let command = patch(&[
        update("src/core.py", 450),
        update("tests/test_core.py", 450),
    ]);
    let plain = serde_json::json!({"tool_name": "apply_patch", "tool_input": {"command": command}});
    let parts = super::section_payloads(&plain).unwrap();
    assert_eq!(parts.len(), 2);
    assert!(parts.iter().all(|part| {
        let body = part["tool_input"]["command"].as_str().unwrap();
        body.starts_with("*** Begin Patch\n*** Update File: ") && body.ends_with("\n*** End Patch")
    }));
    let extra = serde_json::json!({"tool_name": "apply_patch", "tool_input": {"command": command, "workdir": "/"}});
    assert!(super::section_payloads(&extra).is_none());
    let shell = serde_json::json!({"tool_name": "Bash", "tool_input": {"command": command}});
    assert!(super::section_payloads(&shell).is_none());
}

#[test]
fn an_oversized_patch_that_also_deletes_an_ordinary_file_is_allowed() {
    let (home, workspace) = workspace();
    let command = patch(&[
        update("src/core.py", 450),
        "*** Delete File: tests/test_more.py\n".to_owned(),
        update("tests/test_core.py", 450),
    ]);
    assert!(command.len() > crate::MAX_COMMAND_BYTES);
    let result = evaluate(&command, &home, &workspace);
    assert!(super::proven(&result), "{}", result.reason_code);
}
