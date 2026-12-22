use super::{folder_below, program_after_cd, runs_in};
use std::path::PathBuf;

fn workspace(label: &str) -> PathBuf {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/narrower-sink-fixtures")
        .join(format!(
            "python-in-subfolder-{label}-{}",
            std::process::id()
        ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("project/api/src")).unwrap();
    std::fs::create_dir_all(root.join("elsewhere")).unwrap();
    std::fs::write(root.join("project/notes.md"), "x\n").unwrap();
    root.canonicalize().unwrap().join("project")
}

#[test]
fn only_a_real_folder_of_the_workspace_is_entered() {
    let root = workspace("folder");
    let api = root.join("api");
    for (word, folder) in [
        ("api", &api),
        ("./api", &api),
        ("api/", &api),
        (api.to_str().unwrap(), &api),
        (root.to_str().unwrap(), &root),
    ] {
        assert_eq!(folder_below(word, &root).as_ref(), Some(folder), "{word}");
    }
    let outside = root.parent().unwrap().join("elsewhere");
    for word in [
        "",
        ".",
        "./",
        "..",
        "api/..",
        "../elsewhere",
        "missing",
        "notes.md",
        "~/api",
        "-",
        "/",
        outside.to_str().unwrap(),
    ] {
        assert_eq!(folder_below(word, &root), None, "{word}");
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, root.join("out")).unwrap();
        assert_eq!(folder_below("out", &root), None);
    }
}

#[test]
fn one_cd_joined_by_and_leads_the_program() {
    let root = workspace("lead");
    for projected in [
        "cd api && python3 -",
        "cd 'api' && python3",
        "cd api && ls src && python3 -",
        "cd api && PYTHONPATH=src python3 -",
    ] {
        assert!(program_after_cd(projected, &root), "{projected}");
    }
    for projected in [
        "python3 -",
        "cd api; python3 -",
        "cd api || python3 -",
        "cd api && cd src && python3 -",
        "cd missing && python3 -",
        "cd api && sh -",
        "cd api && python3 - && git add -A",
    ] {
        assert!(!program_after_cd(projected, &root), "{projected}");
    }
}

#[test]
fn the_sandbox_takes_the_lead_the_command_really_runs() {
    let root = workspace("sandbox");
    let body = "<<'EOF'\nimport json\nEOF";
    assert!(runs_in(
        "cd api && python3 -",
        &format!("cd api && python3 - {body}"),
        &root
    ));
    assert!(runs_in(
        "cd api && ls src && python3 -",
        &format!("cd api && ls src && python3 - {body}"),
        &root
    ));
    // The projection drops the redirect, which could rewrite a module.
    assert!(!runs_in(
        "cd api && ls src && python3 -",
        &format!("cd api && ls src > json.py && python3 - {body}"),
        &root
    ));
}

/// `shared` is a module of the root alone, `both` one of the root and of `api`.
#[test]
fn a_module_only_the_root_has_is_not_taken_from_a_folder() {
    let root = workspace("modules");
    for module in ["shared", "both", "api/both"] {
        std::fs::create_dir_all(root.join(module)).unwrap();
        std::fs::write(root.join(module).join("__init__.py"), "X = 1\n").unwrap();
    }
    let runs = |line: &str| {
        let command = format!("cd api && python3 - <<'EOF'\n{line}\nEOF");
        runs_in("cd api && python3 -", &command, &root)
    };
    for line in ["import json", "import both", "from both import X", "X = 1"] {
        assert!(runs(line), "{line}");
    }
    for line in [
        "import shared",
        "from shared import X",
        "import json, shared",
        "x = 1; import shared",
        "import both\nimport shared",
        "import \\\n    shared",
        "__import__('shared')",
    ] {
        assert!(!runs(line), "{line}");
    }
}
