use super::*;
use serde_json::json;

fn fixture() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    fs::create_dir_all(root.join("workspace/skills/example")).unwrap();
    fs::create_dir_all(root.join("workspace/other")).unwrap();
    fs::write(root.join("workspace/skills/example/README.md"), "synthetic").unwrap();
    fs::write(root.join("workspace/skills/example/notes.md"), "synthetic").unwrap();
    fs::write(root.join("workspace/.mcp.json"), "{}").unwrap();
    directory
}

fn artifact(kind: &str, typ: &str, config: &str) -> Artifact {
    Artifact {
        item_kind: kind.to_owned(),
        artifact_type: Some(typ.to_owned()),
        config_path: Some(config.to_owned()),
        name: Some("example/notes.md".to_owned()),
        artifact_id: Some("example:skill:example:notes".to_owned()),
    }
}

fn run(source: &str, config: Option<&str>, target: &str, files: &[Option<&str>]) -> Run {
    Run {
        source: source.to_owned(),
        config_path: config.map(str::to_owned),
        target_path: Some(target.to_owned()),
        finding_paths: files.iter().map(|file| file.map(str::to_owned)).collect(),
    }
}

fn paths(cwd: &Path) -> Paths<'_> {
    Paths {
        cwd,
        workspace: None,
        remaining: Cell::new(100_000),
    }
}

#[test]
fn skill_root_all_runs_and_first_findings() {
    let dir = fixture();
    let mut a = artifact("skill", "skill", "workspace/skills/example/notes.md");
    // This artifact kind selects the same marker root by a SKILL.md document.
    fs::write(
        dir.path().join("workspace/skills/example/SKILL.md"),
        "synthetic",
    )
    .unwrap();
    a.config_path = Some("workspace/skills/example/SKILL.md".to_owned());
    let runs = [
        run("cisco-skill-scanner", None, "workspace/other", &[]),
        run(
            "cisco-skill-scanner",
            None,
            "workspace/skills",
            &[
                Some("workspace/skills/example/notes.md"),
                Some("workspace/skills/example"),
                Some("workspace/other"),
                None,
            ],
        ),
        run(
            "cisco-skill-scanner",
            None,
            "workspace/skills/example",
            &[None],
        ),
    ];
    let answer = project(&a, &runs, &paths(dir.path())).unwrap();
    assert_eq!(
        answer.root.as_deref().map(Path::new),
        Some(Path::new("workspace/skills/example"))
    );
    assert_eq!(answer.run_indices, vec![1, 2]);
    assert_eq!(
        answer.findings,
        vec![
            Finding {
                index: 0,
                file: "notes.md".to_owned()
            },
            Finding {
                index: 1,
                file: ".".to_owned()
            },
            Finding {
                index: 3,
                file: "SKILL.md".to_owned()
            },
        ]
    );
}

#[test]
fn skill_file_named_readme_root_has_no_security_layer() {
    let dir = fixture();
    let a = artifact("skill", "skill_file", "workspace/skills/example/notes.md");
    let runs = [run(
        "cisco-skill-scanner",
        None,
        "workspace/skills",
        &[None],
    )];
    let answer = project(&a, &runs, &paths(dir.path())).unwrap();
    assert_eq!(
        answer.root.as_deref().map(Path::new),
        Some(Path::new("workspace/skills/example"))
    );
    assert_eq!(answer.run_indices, vec![0]);
    assert!(answer.findings.is_empty());
}

#[test]
fn mcp_config_precedence_relative_finding_and_missing_root() {
    let dir = fixture();
    let a = artifact("mcp_server", "mcp_server", "workspace/.mcp.json");
    let runs = [
        run(
            "cisco-mcp-scanner",
            Some("workspace/other/config.json"),
            "workspace",
            &[],
        ),
        run(
            "cisco-mcp-scanner",
            Some("workspace/.mcp.json"),
            "workspace",
            &[
                Some(".mcp.json"),
                Some("other/missing.json"),
                Some("../outside"),
                None,
            ],
        ),
        run("cisco-mcp-scanner", None, "workspace/other", &[None]),
    ];
    let answer = project(&a, &runs, &paths(dir.path())).unwrap();
    assert_eq!(answer.root.as_deref(), Some("workspace"));
    assert_eq!(answer.run_indices, vec![1, 2]);
    assert_eq!(
        answer.findings,
        vec![
            Finding {
                index: 0,
                file: ".mcp.json".to_owned()
            },
            Finding {
                index: 1,
                file: Path::new("other")
                    .join("missing.json")
                    .to_string_lossy()
                    .into_owned()
            },
            Finding {
                index: 3,
                file: ".mcp.json".to_owned()
            },
        ]
    );
    let missing = artifact("mcp_tool", "mcp_tool", "workspace/missing.json");
    let runs = [run(
        "cisco-mcp-scanner",
        Some("workspace/missing.json"),
        "workspace",
        &[None],
    )];
    let answer = project(&missing, &runs, &paths(dir.path())).unwrap();
    assert_eq!(answer.root, None);
    assert_eq!(answer.run_indices, vec![0]);
    assert!(answer.findings.is_empty());
}

#[cfg(unix)]
#[test]
fn linked_root_and_ambiguous_loop_do_not_invent_matches() {
    let dir = fixture();
    std::os::unix::fs::symlink("workspace/skills", dir.path().join("linked")).unwrap();
    std::os::unix::fs::symlink("loop", dir.path().join("loop")).unwrap();
    let a = artifact("skill", "skill_file", "workspace/skills/example/notes.md");
    let runs = [run("cisco-skill-scanner", None, "linked", &[None])];
    assert_eq!(
        project(&a, &runs, &paths(dir.path())).unwrap().run_indices,
        vec![0]
    );
    let runs = [run("cisco-skill-scanner", None, "loop", &[])];
    assert_eq!(project(&a, &runs, &paths(dir.path())), Err(UNSUPPORTED));
}

#[test]
fn exact_batch_binding_and_order() {
    let dir = fixture();
    let wire = serde_json::to_vec(&json!({
        "schema": SCHEMA, "cwd": dir.path(), "workspace": null, "runs": [],
        "artifacts": [
            {"item_kind": "mcp_server", "artifact_type": "mcp_server", "name": "example 🐈",
             "artifact_id": null, "config_path": "workspace/.mcp.json"},
            {"item_kind": "mcp_server", "artifact_type": "mcp_server", "name": null,
             "artifact_id": null, "config_path": "missing\0file"}
        ],
    }))
    .unwrap();
    let reply = project_batch(&wire).unwrap();
    assert_eq!(reply["schema"], SCHEMA);
    assert_eq!(reply["request_sha256"], hex::encode(Sha256::digest(&wire)));
    assert_eq!(reply["entries"][0]["projection"]["root"], "workspace");
    assert_eq!(reply["entries"][1], json!({"status":"unsupported"}));
}

#[test]
fn double_slash_root_uses_the_platform_path_grammar() {
    // No filesystem call: Windows accepts this UNC spelling, while POSIX
    // double-root resolution needs the caller's compatibility path.
    assert!(!unsupported_raw("example/path"));
    assert!(unsupported_raw("invalid\0path"));
    #[cfg(unix)]
    {
        assert!(unsupported_raw("//example/share"));
        let request = json!({
            "schema": SCHEMA, "cwd": "/fixture", "workspace": "//example/share",
            "runs": [], "artifacts": [
                {"item_kind": "mcp_server", "artifact_type": "mcp_server", "config_path": "example/.mcp.json"},
                {"item_kind": "agent", "artifact_type": "agent", "config_path": "example/AGENTS.md"}
            ]
        });
        let wire = serde_json::to_vec(&request).unwrap();
        let reply = project_batch(&wire).unwrap();
        assert_eq!(reply["schema"], SCHEMA);
        assert_eq!(reply["request_sha256"], hex::encode(Sha256::digest(&wire)));
        assert_eq!(
            reply["entries"],
            json!([{"status":"unsupported"},{"status":"unsupported"}])
        );
        let mut malformed = request;
        malformed["workspace"] = json!("invalid\0path");
        assert!(project_batch(&serde_json::to_vec(&malformed).unwrap()).is_err());
    }
    #[cfg(windows)]
    assert!(!unsupported_raw("//example/share"));
}

#[test]
fn budget_refusal_is_local_to_the_entry_and_preserves_completed_results() {
    let dir = fixture();
    let artifacts = [
        artifact("unknown", "unknown", "workspace/other"),
        artifact("mcp_server", "mcp_server", "workspace/.mcp.json"),
        artifact("unknown", "unknown", "workspace/other"),
        artifact("agent", "agent", "workspace/skills/example/README.md"),
    ];
    let depleted = Paths {
        cwd: dir.path(),
        workspace: None,
        remaining: Cell::new(0),
    };
    let entries = project_entries(&artifacts, &[], &depleted, MAX_OUTPUT).unwrap();
    assert!(matches!(entries[0], Entry::Ok { .. }));
    assert!(matches!(entries[1], Entry::BudgetExhausted));
    assert!(matches!(entries[2], Entry::Ok { .. }));
    assert!(matches!(entries[3], Entry::BudgetExhausted));

    let paths = paths(dir.path());
    let marker = serde_json::to_vec(&Entry::BudgetExhausted).unwrap().len() + 1;
    let entries = project_entries(&artifacts, &[], &paths, 256 + artifacts.len() * marker).unwrap();
    assert!(entries
        .iter()
        .all(|entry| matches!(entry, Entry::BudgetExhausted)));
}
