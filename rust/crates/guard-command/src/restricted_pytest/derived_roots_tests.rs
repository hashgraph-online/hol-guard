use std::fs;
use std::path::{Path, PathBuf};

use super::{declared, go_token, go_uncommented, ROOT_LIMIT};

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

/// Make each named sibling a project: `marker` at its top.
fn mark(workspace: &Path, names: &[&str], marker: &str) {
    for name in names {
        fs::write(sibling(workspace, name).join(marker), "").unwrap();
    }
}

#[test]
fn cargo_path_dependencies_in_every_table_are_roots() {
    let (_parent, workspace) = layout(&["core", "tools", "macros", "shim", "sys"]);
    mark(
        &workspace,
        &["core", "tools", "macros", "shim", "sys"],
        "Cargo.toml",
    );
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
    let mut roots = declared(&workspace, None, None);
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
    mark(&workspace, &["ui", "lib"], "package.json");
    mark(&workspace, &["py"], "pyproject.toml");
    mark(&workspace, &["poetry"], "setup.py");
    mark(&workspace, &["go-mod", "go-work"], "go.mod");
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
    let roots = declared(&workspace, None, None);
    for name in ["ui", "lib", "py", "poetry", "go-mod", "go-work"] {
        assert!(roots.contains(&sibling(&workspace, name)), "{name} missing");
    }
    assert_eq!(roots.len(), 6, "{roots:?}");
}

#[test]
fn quoted_go_paths_are_decoded_before_they_are_judged() {
    let names = [
        "go lib",
        "raw",
        "work",
        "escaped",
        "nested/dep",
        "unicode-\u{e9}",
    ];
    let (_parent, workspace) = layout(&names);
    mark(&workspace, &names, "go.mod");
    fs::write(
        workspace.join("go.mod"),
        "module example.invalid/app\n\nreplace example.invalid/m => \"../go lib\"\n\
         replace (\n\texample.invalid/r => `../raw`\n\texample.invalid/e => \"../esc\\x61ped\"\n\
         \texample.invalid/u => \"../unicode-\\u00e9\" // note\n)\n",
    )
    .unwrap();
    fs::write(
        workspace.join("go.work"),
        "go 1.22\n\nuse \"../work\" // shared\nuse \"../nested//dep\"\n",
    )
    .unwrap();
    let roots = declared(&workspace, None, None);
    // Go refuses a raw string in these directives, so `raw` is no root.
    for name in ["go lib", "work", "escaped", "nested/dep", "unicode-\u{e9}"] {
        assert!(roots.contains(&sibling(&workspace, name)), "{name} missing");
    }
    assert_eq!(roots.len(), 5, "{roots:?}");
}

#[test]
fn go_strings_are_read_the_way_go_reads_them() {
    assert_eq!(go_uncommented("use \"../a//b\" // c"), "use \"../a//b\" ");
    assert_eq!(go_uncommented("use ../a // c"), "use ../a ");
    assert_eq!(go_uncommented("use \"a\\\"//b\" // c"), "use \"a\\\"//b\" ");
    assert_eq!(
        go_token("\"../esc\\x61ped\""),
        Some("../escaped".to_owned())
    );
    assert_eq!(go_token("\"../\\141\""), Some("../a".to_owned()));
    assert_eq!(go_token("\"../\\U00000061\""), Some("../a".to_owned()));
    for refused in [
        "`../raw`",
        "\"../open",
        "\"../bad\\q\"",
        "\"../\\x+1\"",
        "\"../\\xff\"",
        "../bare\"quote",
        "\"\"",
    ] {
        assert_eq!(go_token(refused), None, "{refused}");
    }
}

#[test]
fn a_named_path_that_is_not_a_safe_sibling_directory_is_never_a_root() {
    let (parent, workspace) = layout(&["lib"]);
    fs::create_dir(workspace.join("inner")).unwrap();
    fs::write(sibling(&workspace, "file.txt"), "x").unwrap();
    fs::create_dir_all(parent.path().join(".ssh")).unwrap();
    fs::write(parent.path().join(".ssh/Cargo.toml"), "").unwrap();
    mark(&workspace, &["lib"], "Cargo.toml");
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
    assert_eq!(
        declared(&workspace, Some(&home), None),
        Vec::<PathBuf>::new()
    );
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
    assert!(declared(&workspace, None, None).is_empty());
}

#[test]
fn the_roots_are_capped() {
    let names: Vec<String> = (0..ROOT_LIMIT + 4)
        .map(|index| format!("dep{index}"))
        .collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let (_parent, workspace) = layout(&refs);
    mark(&workspace, &refs, "Cargo.toml");
    let dependencies: Vec<String> = names
        .iter()
        .map(|name| format!("{name} = {{ path = \"../{name}\" }}"))
        .collect();
    fs::write(
        workspace.join("Cargo.toml"),
        format!("[dependencies]\n{}\n", dependencies.join("\n")),
    )
    .unwrap();
    let kept: Vec<PathBuf> = names[..ROOT_LIMIT]
        .iter()
        .map(|name| sibling(&workspace, name))
        .collect();
    assert_eq!(declared(&workspace, None, None), kept);
}

#[test]
fn a_package_manifest_fills_the_cap_from_its_dependencies_first() {
    let names: Vec<String> = (0..=ROOT_LIMIT)
        .map(|index| format!("dep{index:02}"))
        .collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let (_parent, workspace) = layout(&refs);
    mark(&workspace, &refs, "package.json");
    // The development dependency is written first, yet the cap is filled
    // from `dependencies`: that section takes precedence.
    let entry = |name: &String| format!("\"{name}\": \"file:../{name}\"");
    let dependencies: Vec<String> = names[1..].iter().map(entry).collect();
    fs::write(
        workspace.join("package.json"),
        format!(
            "{{\"devDependencies\": {{{}}}, \"dependencies\": {{{}}}}}",
            entry(&names[0]),
            dependencies.join(", ")
        ),
    )
    .unwrap();
    let kept: Vec<PathBuf> = names[1..]
        .iter()
        .map(|name| sibling(&workspace, name))
        .collect();
    assert_eq!(declared(&workspace, None, None), kept);
}

#[test]
fn a_named_directory_that_is_not_a_project_of_its_kind_is_never_a_root() {
    // A repository's manifest is its own text: naming a documents folder, a
    // hidden data directory, a project of another kind or a project behind a
    // linked manifest grants nothing.
    let (_parent, workspace) = layout(&["Documents", "share/.store", "node-lib", "linked", "real"]);
    fs::write(sibling(&workspace, "Documents/notes.txt"), "x").unwrap();
    fs::write(sibling(&workspace, "share/.store/Cargo.toml"), "").unwrap();
    mark(&workspace, &["node-lib"], "package.json");
    mark(&workspace, &["real"], "Cargo.toml");
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        sibling(&workspace, "real/Cargo.toml"),
        sibling(&workspace, "linked/Cargo.toml"),
    )
    .unwrap();
    fs::write(
        workspace.join("Cargo.toml"),
        "[dependencies]\ndocs = { path = \"../Documents\" }\n\
         store = { path = \"../share/.store\" }\n\
         node = { path = \"../node-lib\" }\n\
         linked = { path = \"../linked\" }\n\
         real = { path = \"../real\" }\n",
    )
    .unwrap();
    assert_eq!(
        declared(&workspace, None, None),
        vec![sibling(&workspace, "real")]
    );
}

#[test]
fn a_workspace_directly_in_the_home_folder_reaches_no_sibling() {
    // Every project of the user sits beside such a workspace, so a manifest
    // naming one of them waits for the folder review instead.
    let (parent, workspace) = layout(&["other-project"]);
    mark(&workspace, &["other-project"], "Cargo.toml");
    fs::write(
        workspace.join("Cargo.toml"),
        "[dependencies]\nother = { path = \"../other-project\" }\n",
    )
    .unwrap();
    assert_eq!(
        declared(&workspace, None, None),
        vec![sibling(&workspace, "other-project")]
    );
    let home = parent.path().canonicalize().unwrap();
    assert_eq!(
        declared(&workspace, Some(&home), None),
        Vec::<PathBuf>::new()
    );
}

#[test]
fn the_guard_home_and_any_project_that_holds_it_are_never_roots() {
    // A Guard home outside the default name, beside the workspace, carrying
    // a manifest of the right kind, grants nothing; nor does a project that
    // contains it or one inside it.
    let (_parent, workspace) = layout(&["guard-state/inner", "outer/guard-home", "lib"]);
    mark(
        &workspace,
        &["guard-state", "guard-state/inner", "outer", "lib"],
        "Cargo.toml",
    );
    fs::write(
        workspace.join("Cargo.toml"),
        "[dependencies]\nstate = { path = \"../guard-state\" }\n\
         inner = { path = \"../guard-state/inner\" }\n\
         outer = { path = \"../outer\" }\n\
         lib = { path = \"../lib\" }\n",
    )
    .unwrap();
    let state = sibling(&workspace, "guard-state");
    let outer_home = sibling(&workspace, "outer/guard-home");
    assert_eq!(
        declared(&workspace, None, Some(&state)),
        vec![sibling(&workspace, "outer"), sibling(&workspace, "lib")]
    );
    assert_eq!(
        declared(&workspace, None, Some(&outer_home)),
        vec![
            sibling(&workspace, "guard-state"),
            sibling(&workspace, "guard-state/inner"),
            sibling(&workspace, "lib")
        ]
    );
}

#[test]
fn a_path_that_climbs_past_the_workspace_parent_needs_a_shared_repository() {
    let top = tempfile::tempdir().unwrap();
    let top_path = top.path().canonicalize().unwrap();
    for project in ["group/app", "group/lib", "other"] {
        fs::create_dir_all(top_path.join(project)).unwrap();
        fs::write(top_path.join(project).join("Cargo.toml"), "").unwrap();
    }
    let workspace = top_path.join("group/app");
    fs::write(
        workspace.join("Cargo.toml"),
        "[dependencies]\nlib = { path = \"../lib\" }\nother = { path = \"../../other\" }\n",
    )
    .unwrap();
    assert_eq!(
        declared(&workspace, None, None),
        vec![top_path.join("group/lib")]
    );
    // Inside one repository, a package elsewhere in it is the repository's own.
    fs::create_dir(top_path.join(".git")).unwrap();
    assert_eq!(
        declared(&workspace, None, None),
        vec![top_path.join("group/lib"), top_path.join("other")]
    );
    // A repository that is the home folder claims nothing beyond the parent.
    assert_eq!(
        declared(&workspace, Some(&top_path), None),
        vec![top_path.join("group/lib")]
    );
    // A checkout nested inside that repository is its own boundary.
    fs::create_dir(workspace.join(".git")).unwrap();
    assert_eq!(
        declared(&workspace, None, None),
        vec![top_path.join("group/lib")]
    );
}

#[test]
fn cargo_members_and_poetry_constraint_arrays_name_roots() {
    let (_parent, workspace) = layout(&["member", "tool", "linux-lib"]);
    mark(&workspace, &["member"], "Cargo.toml");
    mark(&workspace, &["tool", "linux-lib"], "pyproject.toml");
    fs::write(
        workspace.join("Cargo.toml"),
        "[workspace]\nmembers = [\"../member\", \"../crates/*\", \"inner\"]\n",
    )
    .unwrap();
    fs::write(
        workspace.join("pyproject.toml"),
        r#"
[tool.poetry.dependencies]
tool = { path = "../tool" }
lib = [
    { path = "../linux-lib", platform = "linux" },
    { version = "^1.0", platform = "darwin" },
]
"#,
    )
    .unwrap();
    let mut roots = declared(&workspace, None, None);
    roots.sort();
    let mut expected: Vec<PathBuf> = ["linux-lib", "member", "tool"]
        .iter()
        .map(|name| sibling(&workspace, name))
        .collect();
    expected.sort();
    assert_eq!(roots, expected);
}

#[test]
fn an_oversized_manifest_grants_nothing() {
    let (_parent, workspace) = layout(&["lib"]);
    mark(&workspace, &["lib"], "Cargo.toml");
    let padding = "# padding\n".repeat(60 * 1024);
    fs::write(
        workspace.join("Cargo.toml"),
        format!("[dependencies]\nlib = {{ path = \"../lib\" }}\n{padding}"),
    )
    .unwrap();
    assert!(declared(&workspace, None, None).is_empty());
}

#[cfg(unix)]
#[test]
fn a_folder_of_another_account_is_not_lent_by_a_manifest() {
    use std::os::unix::fs::MetadataExt;

    let (_parent, workspace) = layout(&["core"]);
    assert!(super::same_owner(&sibling(&workspace, "core"), &workspace));
    let root = Path::new("/");
    if fs::metadata(root).unwrap().uid() != fs::metadata(&workspace).unwrap().uid() {
        assert!(!super::same_owner(root, &workspace));
    }
    assert!(!super::same_owner(&sibling(&workspace, "gone"), &workspace));
}
