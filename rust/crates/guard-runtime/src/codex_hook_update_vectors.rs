//! The shared list of what an update in place may leave at the paths an
//! older Codex session recorded. The bridge check and the launch check of
//! such a session both read it, so they cannot drift apart.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

const VECTORS: &str = include_str!("../testdata/codex_hook_update/vectors.json");

pub(crate) struct Case<'a> {
    pub(crate) name: &'a str,
    pub(crate) accepted: bool,
}

/// One updated package on disk, and what each release recorded for it.
pub(crate) struct Package {
    _directory: tempfile::TempDir,
    pub(crate) root: PathBuf,
    pub(crate) older: Value,
    pub(crate) current: Value,
}

impl Package {
    pub(crate) fn runtime(&self) -> &Value {
        &self.current["packaged_files"][0]["path"]
    }
}

fn body(release: &str, name: &str) -> String {
    format!("{release} {name}")
}

fn put(path: &Path, body: &str) {
    fs::create_dir_all(path.parent().expect("folder")).expect("folder");
    fs::write(path, body).expect("write");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("mode");
}

/// What `release` recorded: `files` as `[role, path]`, some at a `moved` path.
fn recorded(root: &Path, release: &str, files: &Value, moved: &Value) -> Value {
    let packaged: Vec<Value> = files
        .as_array()
        .expect("files")
        .iter()
        .map(|file| {
            let role = file[0].as_str().expect("role");
            let name = moved[role].as_str().or(file[1].as_str()).expect("path");
            let body = body(release, name);
            json!({
                "role": role,
                "path": root.join(name).to_str(),
                "sha256": hex::encode(Sha256::digest(body.as_bytes())),
                "mode": 0o755,
                "size": body.len(),
                "executable_required": false,
            })
        })
        .collect();
    json!({ "packaged_files": packaged })
}

/// Leaves `kind` at `name`, over the current release's file if it has one.
fn leave(root: &Path, name: &str, kind: &str) {
    let path = root.join(name);
    if path.is_file() {
        fs::remove_file(&path).expect("remove");
    }
    match kind {
        "absent" => assert!(fs::symlink_metadata(&path).is_err()),
        "older_file" => put(&path, &body("older", name)),
        "other_file" => put(&path, "neither release"),
        "changed_byte" => put(&path, &body("newes", name)),
        "directory" => fs::create_dir_all(&path).expect("folder"),
        "dangling_link" => std::os::unix::fs::symlink("nowhere", &path).expect("link"),
        "link_to_file" => std::os::unix::fs::symlink("elsewhere", &path)
            .map(|()| put(&path.with_file_name("elsewhere"), &body("older", name)))
            .expect("link"),
        "unreadable_parent" => {
            let parent = path.parent().expect("folder");
            fs::create_dir_all(parent).expect("folder");
            fs::set_permissions(parent, fs::Permissions::from_mode(0o000)).expect("mode");
        }
        other => panic!("unknown state {other}"),
    }
}

/// Runs `check` once per listed case, on a package laid out for that case.
pub(crate) fn each_case(check: impl Fn(&Case<'_>, &Package)) {
    let vectors: Value = serde_json::from_str(VECTORS).expect("vectors");
    let cases = vectors["cases"].as_array().expect("cases");
    assert!(!cases.is_empty());
    for case in cases {
        let directory = tempfile::tempdir().expect("root");
        let root = fs::canonicalize(directory.path()).expect("canonical");
        let release = case["older"].as_str().expect("release");
        let older = &vectors["older"][release];
        let package = Package {
            older: recorded(&root, "older", older, &case["older_path"]),
            current: recorded(&root, "newer", &vectors["current"], &Value::Null),
            root,
            _directory: directory,
        };
        for file in vectors["current"].as_array().expect("files") {
            let name = file[1].as_str().expect("path");
            put(&package.root.join(name), &body("newer", name));
        }
        let after: &Map<String, Value> = case["after"].as_object().expect("after");
        for (name, kind) in after {
            leave(&package.root, name, kind.as_str().expect("state"));
        }
        let name = case["name"].as_str().expect("name");
        let accepted = case["accepted"].as_bool().expect("answer");
        check(&Case { name, accepted }, &package);
        let sealed = package.root.join("sealed");
        if sealed.is_dir() {
            fs::set_permissions(&sealed, fs::Permissions::from_mode(0o700)).expect("mode");
        }
    }
}
