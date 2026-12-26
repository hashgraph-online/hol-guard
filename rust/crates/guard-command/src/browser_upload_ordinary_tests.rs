use serde_json::json;

use super::*;

fn ordinary(folder: &Path, paths: &[&str]) -> bool {
    let mut arguments = Map::new();
    arguments.insert("paths".to_owned(), json!(paths));
    uploads_ordinary_files(&arguments, Some(folder), None)
}

#[test]
fn a_plain_workspace_file_is_ordinary() {
    let folder = tempfile::tempdir().expect("folder");
    std::fs::write(folder.path().join("report.csv"), "week,total\n1,20\n").expect("file");
    std::fs::write(
        folder.path().join("chart.png"),
        b"\x89PNG\r\n\x1a\n\x00\x01",
    )
    .expect("file");
    assert!(ordinary(folder.path(), &["report.csv"]));
    assert!(ordinary(folder.path(), &["report.csv", "chart.png"]));
}

#[test]
fn a_file_guard_cannot_clear_is_not_ordinary() {
    let folder = tempfile::tempdir().expect("folder");
    let root = folder.path();
    let other = tempfile::tempdir().expect("other");
    let outside = other.path().join("notes.md");
    std::fs::write(&outside, "notes").expect("file");
    std::fs::write(root.join("report.md"), "report").expect("file");
    std::fs::write(root.join(".env"), "MODE=test").expect("file");
    std::fs::write(root.join("bundle.zip"), b"PK\x03\x04rest").expect("file");
    let value = ["AKIA", "Q3EGRZ7XKLMN2PVT"].concat();
    std::fs::write(
        root.join("setup.md"),
        format!("aws_access_key_id = {value}\n"),
    )
    .expect("file");
    let long = vec![b'a'; usize::try_from(MAX_BYTES).expect("size") + 1];
    std::fs::write(root.join("long.txt"), long).expect("file");
    std::fs::create_dir(root.join("folder")).expect("folder");
    let outside = outside.to_string_lossy().into_owned();
    for path in [
        ".env",
        "bundle.zip",
        "setup.md",
        "long.txt",
        "folder",
        "missing.md",
        outside.as_str(),
    ] {
        assert!(!ordinary(root, &[path]), "{path}");
        assert!(
            !ordinary(root, &["report.md", path]),
            "report.md and {path}"
        );
    }
    assert!(!ordinary(root, &[]));
    let mut named = Map::new();
    named.insert("path".to_owned(), json!("report.md"));
    assert!(!uploads_ordinary_files(&named, None, None));
}
