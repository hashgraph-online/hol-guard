use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use serde_json::json;

fn write(path: std::path::PathBuf, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

#[cfg(unix)]
/// An Oh My Pi `glob` lists only the names its selector matches below the
/// fixed folder, so a local settings backup elsewhere in a checkout outside
/// the session folder holds only the selectors that can name it.
#[test]
fn a_glob_outside_the_session_is_held_only_by_names_its_selector_matches() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-omp-glob-selector")
        .join(format!("home-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let root = std::fs::canonicalize(root).unwrap();
    let home = root.join("home");
    let project = home.join("project");
    let clone = home.join("edge-clone");
    for file in ["README.md", "package.json", "workers/api/src/session.ts"] {
        write(clone.join(file), "synthetic fixture\n");
    }
    write(clone.join(".env.bak"), "EDGE_SETTING=synthetic\n");
    write(
        clone.join("workers/api/.dev.vars"),
        "EDGE_SETTING=synthetic\n",
    );
    write(project.join("README.md"), "synthetic fixture\n");
    let allowed = |selector: &str| {
        let path = format!("{}/{selector}", clone.display());
        evaluate_pre_tool_envelope_with_context(
            "omp",
            "PreToolUse",
            &json!({"tool_name": "glob", "tool_input": {"path": path}}),
            None,
            None,
            home.to_str(),
            project.to_str(),
        )
        .minimum_action
            == "allow"
    };
    for selector in ["**/*.ts", "*.md", "workers/**/*.ts", "*.json"] {
        assert!(allowed(selector), "{selector}");
    }
    for selector in [
        ".env*",
        "**/.dev.vars",
        "**/*.bak",
        "**/*",
        "*",
        "workers/**/*",
    ] {
        assert!(!allowed(selector), "{selector}");
    }
    let _ = std::fs::remove_dir_all(&root);
}
