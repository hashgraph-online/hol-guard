//! Native modules a linked worktree borrows load like the workspace's own.
use super::*;
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// A library that needs no other: this host's own program loader.
fn library() -> Option<PathBuf> {
    ["/lib64/ld-linux-x86-64.so.2", "/lib/ld-linux-aarch64.so.1"]
        .iter()
        .find_map(|path| Path::new(path).canonicalize().ok())
}

/// The files a run in `workspace` that also reads `read_only` may load as code.
fn loadable(root: &Path, workspace: &Path, read_only: &[&Path]) -> Vec<String> {
    let private = root.join("private");
    fs::create_dir(&private).unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
    let image = workspace.join("runner");
    fs::write(&image, "#!/bin/sh\n").unwrap();
    let input = json!({"profile_version":"vitest-readonly-v1","workspace":workspace,"cwd":workspace,
        "private_root":private,"allowed_executables":[image],"read_only_roots":read_only,
        "output_roots":[],"command":[image],"backend_executable":"/usr/bin/bwrap",
        "backend":"linux-bubblewrap","platform":"linux","search_path":""});
    prepare::argv_with_system(&input, &[], &[], Instant::now() + Duration::from_secs(20)).unwrap();
    let raw = fs::read(private.join(plan::FILENAME)).unwrap();
    let snapshot: Value = serde_json::from_slice(&raw).unwrap();
    let mut found: Vec<_> = snapshot["mapping_records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|record| Path::new(record["path"].as_str().unwrap()))
        .filter(|path| *path != image)
        .map(|path| path.strip_prefix(root).unwrap().display().to_string())
        .collect();
    found.sort();
    found
}

#[test]
fn a_borrowed_package_loads_its_native_module_and_no_other_read_only_folder_does() {
    let Some(library) = library() else {
        return;
    };
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    for folder in [
        "work/node_modules/own",
        "main/node_modules/borrowed",
        "main/native",
    ] {
        let folder = root.join(folder);
        fs::create_dir_all(&folder).unwrap();
        fs::copy(&library, folder.join("binding.node")).unwrap();
    }
    fs::write(root.join("main/node_modules/borrowed/fake.node"), "text").unwrap();
    let (modules, native) = (root.join("main/node_modules"), root.join("main/native"));
    assert_eq!(
        loadable(&root, &root.join("work"), &[&modules, &native]),
        [
            "main/node_modules/borrowed/binding.node",
            "work/node_modules/own/binding.node",
        ]
    );
}

#[test]
fn only_a_folder_that_is_node_modules_itself_offers_modules() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    for folder in ["main/node_modules/package", "other"] {
        fs::create_dir_all(root.join(folder)).unwrap();
    }
    fs::create_dir(root.join("work")).unwrap();
    std::os::unix::fs::symlink(root.join("other"), root.join("work/node_modules")).unwrap();
    let asked = [
        "main/node_modules",
        "main/node_modules/package",
        "main",
        "other",
        "work/node_modules",
        "missing/node_modules",
    ]
    .map(|name| root.join(name));
    assert_eq!(
        discovery::borrowed_packages(&asked),
        [root.join("main/node_modules")]
    );
}
