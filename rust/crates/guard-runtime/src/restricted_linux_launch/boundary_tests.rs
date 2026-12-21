//! Loader admission, mapping-record validation and credential-free discovery.
use super::*;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn root() -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    (directory, root)
}

fn executable(path: &Path, interpreter: Option<&[u8]>) {
    let count: u16 = if interpreter.is_some() { 2 } else { 1 };
    let mut bytes = b"\x7fELF\x02\x01\x01".to_vec();
    bytes.extend([0u8; 9]);
    bytes.extend(2u16.to_le_bytes());
    bytes.extend(183u16.to_le_bytes());
    bytes.extend(1u32.to_le_bytes());
    bytes.extend(0u64.to_le_bytes());
    bytes.extend(64u64.to_le_bytes());
    bytes.extend(0u64.to_le_bytes());
    bytes.extend(0u32.to_le_bytes());
    bytes.extend(64u16.to_le_bytes());
    bytes.extend(56u16.to_le_bytes());
    bytes.extend(count.to_le_bytes());
    bytes.extend([0u8; 6]);
    let mut program = |kind: u32, flags: u32, offset: u64, size: u64, align: u64| {
        bytes.extend(kind.to_le_bytes());
        bytes.extend(flags.to_le_bytes());
        for value in [offset, 0, 0, size, size, align] {
            bytes.extend(value.to_le_bytes());
        }
    };
    program(1, 5, 0, 64, 4096);
    if let Some(interpreter) = interpreter {
        program(3, 4, 64 + 56 * count as u64, interpreter.len() as u64, 1);
    }
    if let Some(interpreter) = interpreter {
        bytes.extend(interpreter);
    }
    fs::write(path, bytes).unwrap();
}

#[test]
fn a_static_image_does_not_receive_a_loader() {
    let (_directory, root) = root();
    let image = root.join("native");
    executable(&image, None);
    assert_eq!(elf::resolve(&image), Ok(None));
}

#[test]
fn an_unapproved_or_malformed_loader_cannot_receive_an_exec_grant() {
    let (_directory, root) = root();
    let image = root.join("native");
    for interpreter in [
        &b"/tmp/loader\x00"[..],
        b"/bin/sh\x00",
        b"/lib/ld-linux-aarch64.so.1",
        b"/lib/ld\x00extra\x00",
    ] {
        executable(&image, Some(interpreter));
        assert!(
            elf::resolve(&image).is_err(),
            "interpreter={:?}",
            String::from_utf8_lossy(interpreter)
        );
    }
}

#[test]
fn bad_native_metadata_does_not_fall_back_to_a_guessed_loader() {
    let (_directory, root) = root();
    let image = root.join("native");
    for content in [&b""[..], b"\x7fELF", &[0u8; 4096]] {
        fs::write(&image, content).unwrap();
        assert!(elf::resolve(&image).is_err(), "length={}", content.len());
    }
}

#[test]
fn an_executable_symlink_must_already_be_resolved_by_its_owner() {
    let (_directory, root) = root();
    let actual = root.join("native");
    let alias = root.join("alias");
    executable(&actual, None);
    symlink(&actual, &alias).unwrap();
    assert_eq!(elf::resolve(&actual), Ok(None));
    assert!(elf::resolve(&alias).is_err());
}

fn record(path: &Path) -> Value {
    fs::write(path, b"synthetic approved executable").unwrap();
    let metadata = fs::metadata(path).unwrap();
    json!({
        "path": path,
        "identity": [
            metadata.dev(),
            metadata.ino(),
            metadata.len(),
            metadata.mtime() as u64 * 1_000_000_000 + metadata.mtime_nsec() as u64,
            metadata.mode(),
        ],
        "sha256": "ab".repeat(32),
        "targets": [path],
    })
}

#[test]
fn malformed_mapping_evidence_is_rejected() {
    let (_directory, root) = root();
    let path = root.join("approved");
    let approved = BTreeSet::from([path.clone()]);
    let valid = record(&path);
    let records = mapping_records::validate(&json!([&valid]), &approved).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].aliases, vec![path.clone()]);
    for mutation in [
        "extra",
        "relative",
        "parent",
        "unbound",
        "boolean",
        "size",
        "hash",
        "alias",
        "duplicate",
    ] {
        let mut record = valid.clone();
        let mut approved = approved.clone();
        let mut records = vec![];
        match mutation {
            "extra" => record["override"] = json!(true),
            "relative" => record["path"] = json!("relative"),
            "parent" => record["targets"] = json!([path, "/tmp/../escape"]),
            "unbound" => approved.clear(),
            "boolean" => record["identity"][0] = json!(true),
            "size" => record["identity"][2] = json!(1024u64 * 1024 * 1024),
            "hash" => record["sha256"] = json!("z".repeat(64)),
            "alias" => record["targets"] = json!([path, path]),
            _ => records.push(record.clone()),
        }
        records.push(record);
        assert!(
            mapping_records::validate(&json!(records), &approved).is_err(),
            "mutation={mutation}"
        );
    }
}

#[test]
fn ordinary_source_is_admitted_without_reading_credential_data() {
    let (_directory, root) = root();
    let source = root.join("source.py");
    fs::write(&source, "ordinary source").unwrap();
    for name in [
        ".env",
        ".ENV.local",
        ".npmrc",
        "private-key.pem",
        "wallet.key",
    ] {
        fs::write(root.join(name), "synthetic fixture only").unwrap();
    }
    fs::create_dir(root.join(".ssh")).unwrap();
    fs::write(root.join(".ssh/config"), "synthetic fixture only").unwrap();
    let (grants, _) =
        paths::collect_with_candidates(&root, 100, Instant::now() + Duration::from_secs(5))
            .unwrap();
    let metadata = fs::metadata(&source).unwrap();
    assert_eq!(grants, vec![(source, metadata.dev(), metadata.ino())]);
}

fn oversize_tree(root: &Path, subtrees: usize, files: usize) {
    fs::create_dir(root.join("small")).unwrap();
    fs::write(root.join("small/a.py"), "ordinary source").unwrap();
    for subtree in 0..subtrees {
        let directory = root.join(format!("big/d{subtree}"));
        fs::create_dir_all(&directory).unwrap();
        for file in 0..files {
            fs::write(directory.join(format!("f{file}.py")), "ordinary source").unwrap();
        }
    }
}

#[test]
fn a_system_folder_drops_a_subtree_over_budget_instead_of_failing_the_run() {
    for (subtrees, files) in [(1, 25), (10, 5)] {
        let (_directory, root) = root();
        oversize_tree(&root, subtrees, files);
        let deadline = Instant::now() + Duration::from_secs(5);
        assert_eq!(
            paths::collect_with_candidates(&root, 20, deadline).unwrap_err(),
            "Linux workspace discovery exceeds its entry budget.",
            "the workspace and runtime folders still fail when they cannot grant everything"
        );
        let (grants, candidates) =
            paths::collect_system_with_candidates(&root, 20, deadline, 1, 20, &[]).unwrap();
        let metadata = fs::metadata(root.join("small/a.py")).unwrap();
        assert_eq!(
            grants,
            vec![(root.join("small/a.py"), metadata.dev(), metadata.ino())],
            "only the subtree inside the budget is granted"
        );
        assert_eq!(
            candidates.keys().collect::<Vec<_>>(),
            vec!["a.py"],
            "a dropped subtree leaves no loader candidate behind"
        );
    }
}

#[test]
fn a_system_folder_inside_its_budget_grants_every_subtree() {
    let (_directory, root) = root();
    oversize_tree(&root, 2, 3);
    let (grants, _) = paths::collect_system_with_candidates(
        &root,
        100,
        Instant::now() + Duration::from_secs(5),
        1,
        100,
        &[],
    )
    .unwrap();
    assert_eq!(grants.len(), 1 + 2 * 3);
}

#[test]
fn a_folder_above_the_system_folders_drops_only_the_oversize_subtree_two_levels_down() {
    for (subtrees, files) in [(1, 25), (10, 5)] {
        let (_directory, root) = root();
        fs::create_dir(root.join("lib")).unwrap();
        fs::create_dir(root.join("bin")).unwrap();
        fs::write(root.join("bin/tool.py"), "ordinary source").unwrap();
        oversize_tree(&root.join("lib"), subtrees, files);
        let deadline = Instant::now() + Duration::from_secs(5);
        let (one, _) =
            paths::collect_system_with_candidates(&root, 20, deadline, 1, 20, &[]).unwrap();
        assert_eq!(
            one.len(),
            1,
            "one level down drops the whole lib folder, keeping only bin"
        );
        let (two, _) =
            paths::collect_system_with_candidates(&root, 20, deadline, 2, 20, &[]).unwrap();
        let mut names: Vec<_> = two.iter().map(|g| g.0.clone()).collect();
        names.sort();
        assert_eq!(
            names,
            vec![root.join("bin/tool.py"), root.join("lib/small/a.py")],
            "two levels down keeps the small sibling of the oversize subtree"
        );
    }
}

#[test]
fn a_subtree_over_the_unit_limit_is_dropped_though_the_folder_fits() {
    let (_directory, root) = root();
    oversize_tree(&root, 2, 6);
    let deadline = Instant::now() + Duration::from_secs(5);
    let (grants, _) =
        paths::collect_system_with_candidates(&root, 200, deadline, 1, 10, &[]).unwrap();
    let metadata = fs::metadata(root.join("small/a.py")).unwrap();
    assert_eq!(
        grants,
        vec![(root.join("small/a.py"), metadata.dev(), metadata.ino())],
        "the 12-entry subtree is over the unit limit of 10 and the 1-entry one is not"
    );
    let (all, _) =
        paths::collect_system_with_candidates(&root, 200, deadline, 1, 100, &[]).unwrap();
    assert_eq!(all.len(), 1 + 2 * 6);
}

#[test]
fn a_subtree_holding_a_required_path_is_never_dropped() {
    let (_directory, root) = root();
    oversize_tree(&root, 10, 5);
    let deadline = Instant::now() + Duration::from_secs(5);
    let inside = root.join("big/d3/f1.py");
    assert_eq!(
        paths::collect_system_with_candidates(&root, 20, deadline, 1, 20, &[inside]).unwrap_err(),
        "Linux workspace discovery exceeds its entry budget.",
        "an executable or runtime folder inside the oversize subtree keeps the strict failure"
    );
    let runtime = root.join("small");
    let (grants, _) =
        paths::collect_system_with_candidates(&root, 20, deadline, 1, 20, &[runtime]).unwrap();
    assert_eq!(
        grants.len(),
        1,
        "a required path in a kept subtree changes nothing"
    );
}
