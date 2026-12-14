use std::fs;
use std::path::{Path, PathBuf};

use super::{declared, ROOT_LIMIT};

/// A parent with the workspace `app` and the sibling directories named.
fn layout(siblings: &[&str]) -> (tempfile::TempDir, PathBuf) {
    let parent = tempfile::tempdir().unwrap();
    let workspace = parent.path().join("app");
    fs::create_dir(&workspace).unwrap();
    for sibling in siblings {
        fs::create_dir_all(parent.path().join(sibling)).unwrap();
    }
    let workspace = workspace.canonicalize().unwrap();
    (parent, workspace)
}

fn sibling(workspace: &Path, name: &str) -> PathBuf {
    workspace.parent().unwrap().join(name)
}

#[test]
fn cargo_path_dependencies_in_every_table_are_roots() {
    let (_parent, workspace) = layout(&["core", "tools", "macros", "shim", "sys"]);
    fs::write(
        workspace.join("Cargo.toml"),
        r#"
[package]
name = "app"
[dependencies]
core = { path = "../core" }
serde = "1"
[dev-dependencies]
tools = { path = "../tools" }
[workspace.dependencies]
macros = { path = "../macros" }
[target.'cfg(unix)'.dependencies]
sys = { path = "../sys" }
[patch.crates-io]
shim = { path = "../shim" }
"#,
    )
    .unwrap();
    let mut roots = declared(&workspace, None);
    roots.sort();
    let mut expected: Vec<PathBuf> = ["core", "macros", "shim", "sys", "tools"]
        .iter()
        .map(|name| sibling(&workspace, name))
        .collect();
    expected.sort();
    assert_eq!(roots, expected);
}

#[test]
fn node_python_and_go_manifests_name_their_local_paths() {
    let (_parent, workspace) = layout(&["ui", "lib", "py", "poetry", "go-mod", "go-work"]);
    fs::write(
        workspace.join("package.json"),
        r#"{"dependencies":{"ui":"file:../ui","left":"^1.0.0"},"devDependencies":{"lib":"link:../lib"}}"#,
    )
    .unwrap();
    fs::write(
        workspace.join("pyproject.toml"),
        "[tool.uv.sources]\npy = { path = \"../py\", editable = true }\n\
         [tool.poetry.group.dev.dependencies]\npoetry = { path = \"../poetry\" }\n",
    )
    .unwrap();
    fs::write(
        workspace.join("go.mod"),
        "module example.invalid/app\n\nreplace example.invalid/m => ../go-mod // local\n\
         replace (\n\texample.invalid/n v1.0.0 => example.invalid/fork v1.1.0\n)\n",
    )
    .unwrap();
    fs::write(
        workspace.join("go.work"),
        "go 1.22\n\nuse (\n\t.\n\t../go-work\n)\n",
    )
    .unwrap();
    let roots = declared(&workspace, None);
    for name in ["ui", "lib", "py", "poetry", "go-mod", "go-work"] {
        assert!(roots.contains(&sibling(&workspace, name)), "{name} missing");
    }
    assert_eq!(roots.len(), 6, "{roots:?}");
}

#[test]
fn a_named_path_that_is_not_a_safe_sibling_directory_is_never_a_root() {
    let (parent, workspace) = layout(&["lib"]);
    fs::create_dir(workspace.join("inner")).unwrap();
    fs::write(sibling(&workspace, "file.txt"), "x").unwrap();
    fs::create_dir_all(parent.path().join(".ssh")).unwrap();
    let home = parent.path().canonicalize().unwrap();
    let cases = [
        "/opt/absolute",
        "~/lib",
        "$HOME/lib",
        "../missing",
        "../file.txt",
        "./inner",
        "..",
        "../../",
        "../.ssh",
    ];
    let dependencies: Vec<String> = cases
        .iter()
        .enumerate()
        .map(|(index, path)| format!("d{index} = {{ path = \"{path}\" }}"))
        .collect();
    fs::write(
        workspace.join("Cargo.toml"),
        format!("[dependencies]\n{}\n", dependencies.join("\n")),
    )
    .unwrap();
    assert_eq!(declared(&workspace, Some(&home)), Vec::<PathBuf>::new());
}

#[test]
fn a_manifest_that_is_a_link_or_unreadable_grants_nothing() {
    let (parent, workspace) = layout(&["lib"]);
    let outside = parent.path().join("elsewhere.toml");
    fs::write(&outside, "[dependencies]\nlib = { path = \"../lib\" }\n").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, workspace.join("Cargo.toml")).unwrap();
    fs::write(workspace.join("package.json"), "{not json").unwrap();
    fs::write(workspace.join("pyproject.toml"), "[tool.uv.sources\n").unwrap();
    assert!(declared(&workspace, None).is_empty());
}

#[test]
fn the_roots_are_capped() {
    let names: Vec<String> = (0..ROOT_LIMIT + 4)
        .map(|index| format!("dep{index}"))
        .collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let (_parent, workspace) = layout(&refs);
    let dependencies: Vec<String> = names
        .iter()
        .map(|name| format!("{name} = {{ path = \"../{name}\" }}"))
        .collect();
    fs::write(
        workspace.join("Cargo.toml"),
        format!("[dependencies]\n{}\n", dependencies.join("\n")),
    )
    .unwrap();
    assert_eq!(declared(&workspace, None).len(), ROOT_LIMIT);
}
