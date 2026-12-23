//! A names-only `Glob` prints only the names its pattern selects.

use super::{fixture, write, write_index};

/// A sensitive file the pattern cannot select is never printed, so it no
/// longer holds a listing of unrelated names elsewhere in the tree. One the
/// pattern can select, in any letter case or at any depth, still does.
#[test]
fn a_glob_is_held_only_by_sensitive_names_its_pattern_selects() {
    let (home, project) = fixture();
    for name in [
        "src/one.ts",
        "docs/pr-body.md",
        ".github/PULL_REQUEST_TEMPLATE.md",
        "README.md",
    ] {
        write(&project.join(name), "text\n");
    }
    write(&project.join(".env"), "MODE=prod\n");
    write(&project.join("config/.env.local"), "MODE=dev\n");
    write_index(&project.join(".git"), &["src/one.ts", "README.md"]);
    // The session works in another checkout: inside its own workspace any
    // listing is allowed, so this measures a folder outside it.
    let workspace = home.join("other-checkout");
    std::fs::create_dir_all(&workspace).unwrap();
    let glob = |pattern: &str, path: Option<&str>| {
        let mut input = serde_json::json!({"pattern": pattern});
        if let Some(path) = path {
            input["path"] = serde_json::json!(project.join(path));
        } else {
            input["path"] = serde_json::json!(project);
        }
        crate::pretool::search_scope::claude_glob_scope_proven(
            &serde_json::json!({"tool_name": "Glob", "tool_input": input}),
            home.to_str(),
            workspace.to_str(),
        )
    };
    for pattern in [
        "pr-body.md",
        "**/pr-body.md",
        "*.ts",
        "**/*.md",
        ".github/*TEMPLATE*",
        ".github/**",
        "config/*.ts",
        "README.md",
    ] {
        assert!(glob(pattern, None), "{pattern}");
    }
    assert!(glob("*.json", Some("config")));
    for pattern in [
        ".env",
        ".ENV",
        "*.env*",
        "**/.env.local",
        "**/*.local",
        "config/*",
        "config/**",
        "*",
        "**",
        ".*",
        "**/*",
    ] {
        assert!(!glob(pattern, None), "{pattern}");
    }
    assert!(!glob("*.local", Some("config")));
    assert!(!glob(".ENV.LOCAL", Some("config")));
}
