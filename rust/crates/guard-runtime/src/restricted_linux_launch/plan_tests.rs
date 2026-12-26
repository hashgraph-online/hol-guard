use super::*;
use serde_json::json;

fn payload(command: &Path, approved: &Path, records: Value) -> Value {
    json!({"schema":"guard-linux-readonly-plan.v2","command":[command],"read_roots":[],
        "read_files":[],"list_roots":[],"write_roots":[],"executables":[approved],
        "read_identities":[],"write_identities":[],"device_files":[],"mapping_records":records})
}

#[test]
fn a_spelling_the_approved_image_is_bound_over_is_that_image() {
    let base = tempfile::tempdir().unwrap();
    let top = base.path().canonicalize().unwrap();
    let [approved, spelled, other] = ["approved", "spelled", "other"].map(|name| {
        let path = top.join(name);
        std::fs::write(&path, name).unwrap();
        path
    });
    let records = json!([{"path": approved, "targets": [approved, spelled]}]);
    assert!(parse(payload(&spelled, &approved, records.clone())).is_ok());
    // Nothing is bound there.
    assert!(parse(payload(&other, &approved, records)).is_err());
    // The image bound there was never approved to run.
    let records = json!([{"path": other, "targets": [spelled]}]);
    assert!(parse(payload(&spelled, &approved, records)).is_err());
}

#[test]
fn a_link_swapped_after_approval_is_not_the_approved_image() {
    let base = tempfile::tempdir().unwrap();
    let top = base.path().canonicalize().unwrap();
    let [approved, other, link] = ["approved", "other", "link"].map(|name| top.join(name));
    std::fs::write(&approved, b"approved").unwrap();
    std::fs::write(&other, b"other").unwrap();
    std::os::unix::fs::symlink(&approved, &link).unwrap();
    let records = json!([{"path": approved, "targets": [approved]}]);
    assert!(parse(payload(&link, &approved, records.clone())).is_ok());
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(&other, &link).unwrap();
    assert!(parse(payload(&link, &approved, records)).is_err());
}

/// Inode evidence names each read file once, in any order, and no other file.
#[test]
fn inode_evidence_names_every_read_file_once() {
    let listed = [PathBuf::from("/lib/a"), PathBuf::from("/lib/b")];
    let accepts = |records: Value, paths: &[PathBuf]| identities(&records, paths).is_ok();
    assert!(accepts(
        json!([["/lib/a", 1, 2], ["/lib/b", 1, 3]]),
        &listed
    ));
    assert!(accepts(
        json!([["/lib/b", 1, 3], ["/lib/a", 1, 2]]),
        &listed
    ));
    assert!(!accepts(json!([["/lib/a", 1, 2]]), &listed), "one missing");
    assert!(
        !accepts(json!([["/lib/a", 1, 2], ["/lib/c", 1, 3]]), &listed),
        "another file"
    );
    let repeated = [listed[0].clone(), listed[0].clone()];
    let records = json!([["/lib/a", 1, 2], ["/lib/a", 1, 3]]);
    assert!(!accepts(records, &repeated), "one path, two identities");
}

/// A folder is granted with the identity discovery proved, once, and never by name alone.
#[test]
fn a_whole_folder_needs_its_identity_and_is_named_once() {
    let folder = json!(["/usr/lib/synthetic", 1, 2]);
    let known = read_roots(&json!([folder])).unwrap();
    assert_eq!(known[0].path, PathBuf::from("/usr/lib/synthetic"));
    assert_eq!(known[0].identity, (1, 2));
    for refused in [
        json!(["/usr/lib/synthetic"]),
        json!([["/usr/lib/synthetic"]]),
        json!([["/usr/lib/synthetic", 1]]),
        json!([["usr/lib/synthetic", 1, 2]]),
        json!([folder, ["/usr/lib/synthetic", 1, 3]]),
        json!(null),
    ] {
        assert!(read_roots(&refused).is_err(), "{refused}");
    }
}
