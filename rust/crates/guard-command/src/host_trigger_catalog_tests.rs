use super::*;

#[test]
fn built_in_catalog_parses() {
    assert!(catalog().is_some());
}

#[test]
fn catalog_names_the_repository_surfaces_adr_0024_denies() {
    let git = git_directory_entries().unwrap();
    for entry in [
        "config",
        "config.worktree",
        "config.lock",
        "hooks",
        "info",
        "commondir",
        "gitdir",
        "modules",
        "worktrees",
        "objects/info",
    ] {
        assert!(git.contains(&entry), "{entry}");
    }
    assert_eq!(workspace_files().unwrap(), vec![".gitattributes"]);
    let directories = workspace_directories().unwrap();
    for directory in [".vscode", ".idea", ".devcontainer", ".hg", ".svn", "_darcs"] {
        assert!(directories.contains(&directory), "{directory}");
    }
}

fn with(surfaces: &str) -> String {
    format!(
        r#"{{"schemaVersion":"guard.host-triggers.v1","comment":"c","surfaces":[{surfaces}],"upstreamKeys":["branch.*.remote"]}}"#
    )
}

#[test]
fn a_malformed_catalog_is_refused() {
    let good = r#"{"id":"a","summary":"s","workspaceFiles":[".gitattributes"]}"#;
    assert!(parse(&with(good)).is_some());
    for bad in [
        // Unknown field.
        r#"{"id":"a","summary":"s","workspaceFiles":["x"],"extra":1}"#,
        // A surface that names nothing.
        r#"{"id":"a","summary":"s"}"#,
        // Path segments that escape or are empty.
        r#"{"id":"a","summary":"s","workspaceFiles":[".."]}"#,
        r#"{"id":"a","summary":"s","gitDirectory":["hooks/../config"]}"#,
        r#"{"id":"a","summary":"s","gitDirectory":["/hooks"]}"#,
        r#"{"id":"a","summary":"s","workspaceDirectories":["a//b"]}"#,
        // A character the profile would have to escape.
        r#"{"id":"a","summary":"s","workspaceFiles":["a b"]}"#,
        // A configuration key that is not section.key.
        r#"{"id":"a","summary":"s","workspaceFiles":["x"],"configKeys":["core"]}"#,
        r#"{"id":"a","summary":"s","workspaceFiles":["x"],"configKeys":["a.b.c.d"]}"#,
    ] {
        assert!(parse(&with(bad)).is_none(), "{bad}");
    }
    let repeated = format!("{good},{good}");
    assert!(parse(&with(&repeated)).is_none());
    assert!(parse(&with("")).is_none());
    assert!(parse(&with(good).replace("guard.host-triggers.v1", "guard.other.v1")).is_none());
}
