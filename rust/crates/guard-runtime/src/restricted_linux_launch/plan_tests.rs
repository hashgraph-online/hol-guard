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
