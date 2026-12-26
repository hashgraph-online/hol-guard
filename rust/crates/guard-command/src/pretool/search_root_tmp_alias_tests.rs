//! Content searches and globs over a folder spelled below macOS's `/tmp`
//! alias. The host follows the fixed `/tmp -> /private/tmp` link, so a search
//! spelled through the alias gets the decision of its `/private/tmp` spelling.

use std::path::Path;

fn search(
    harness: &str,
    tool: &str,
    input: serde_json::Value,
    home: &Path,
    cwd: &Path,
) -> guard_contracts::PreToolResultV1 {
    super::super::super::evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": input,
        }),
        None,
        None,
        home.to_str(),
        cwd.to_str(),
    )
}

/// The calls an agent makes over one folder, spelled as it wrote them.
fn searches(folder: &str) -> [(&'static str, &'static str, serde_json::Value); 3] {
    [
        (
            "omp",
            "grep",
            serde_json::json!({"pattern": "railStage", "path": folder}),
        ),
        (
            "claude-code",
            "Grep",
            serde_json::json!({"pattern": "railStage", "path": folder}),
        ),
        (
            "claude-code",
            "Glob",
            serde_json::json!({"pattern": "*.ts", "path": folder}),
        ),
    ]
}

/// `(harness, tool, minimum action, reason code)` for each search.
fn decisions(folder: &Path, home: &Path, cwd: &Path) -> Vec<(String, String, String, String)> {
    searches(folder.to_str().unwrap())
        .into_iter()
        .map(|(harness, tool, input)| {
            let decision = search(harness, tool, input, home, cwd);
            (
                harness.to_owned(),
                tool.to_owned(),
                decision.minimum_action,
                decision.reason_code,
            )
        })
        .collect()
}

fn allowed(decisions: &[(String, String, String, String)], tool: &str) -> bool {
    decisions
        .iter()
        .any(|(_, name, action, _)| name == tool && action == "allow")
}

#[test]
fn searches_follow_the_tmp_alias_but_not_links_below_it() {
    let tmp = Path::new("/tmp");
    if std::fs::canonicalize(tmp).ok().as_deref() != Some(Path::new("/private/tmp")) {
        return;
    }
    let alias_root = tmp.join(format!("guard-search-alias-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&alias_root);
    let home = alias_root.join("home");
    let session = home.join("session");
    let worktree = alias_root.join("feature-worktree");
    let secrets = worktree.join("config");
    std::fs::create_dir_all(&session).unwrap();
    std::fs::create_dir_all(worktree.join(".git").join("info")).unwrap();
    std::fs::create_dir_all(worktree.join("src")).unwrap();
    std::fs::create_dir_all(&secrets).unwrap();
    std::fs::write(worktree.join("src/rail.ts"), "const railStage = 1;\n").unwrap();
    std::fs::write(secrets.join(".env"), "railStage_TOKEN=synthetic\n").unwrap();
    std::os::unix::fs::symlink(worktree.join("src"), worktree.join("linked-src")).unwrap();
    // Harnesses report the canonical session paths.
    let real_root = std::fs::canonicalize(&alias_root).unwrap();
    let home = std::fs::canonicalize(&home).unwrap();
    let session = std::fs::canonicalize(&session).unwrap();
    let inside = real_root.join("feature-worktree");

    // From inside the worktree and from a session folder beside it.
    for cwd in [&inside, &session] {
        for folder in ["feature-worktree/src", "feature-worktree"] {
            let aliased = decisions(&alias_root.join(folder), &home, cwd);
            let real = decisions(&real_root.join(folder), &home, cwd);
            assert_eq!(aliased, real, "{folder} from {}", cwd.display());
        }
        // Only the fixed alias is mapped: a link below it keeps its review.
        let linked = decisions(&alias_root.join("feature-worktree/linked-src"), &home, cwd);
        for tool in ["grep", "Grep", "Glob"] {
            assert!(
                !allowed(&linked, tool),
                "{tool} linked-src from {}",
                cwd.display()
            );
        }
    }
    // From inside the worktree the source folder is proven, and a folder
    // whose walk reaches a matching `.env` is not.
    let source = decisions(&alias_root.join("feature-worktree/src"), &home, &inside);
    let whole = decisions(&alias_root.join("feature-worktree"), &home, &inside);
    for tool in ["grep", "Grep", "Glob"] {
        assert!(allowed(&source, tool), "{tool} src: {source:?}");
    }
    for tool in ["grep", "Grep"] {
        assert!(!allowed(&whole, tool), "{tool} worktree: {whole:?}");
    }

    let _ = std::fs::remove_dir_all(alias_root);
}
