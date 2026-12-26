use serde_json::json;

use super::*;

/// Stands for the relay's own check of a whole picture.
fn is_picture(extension: &str, content: &[u8]) -> bool {
    extension == "png" && content.starts_with(b"\x89PNG\r\n\x1a\n") && content.ends_with(b"END")
}

fn ordinary(folder: &Path, paths: &[&str]) -> bool {
    let mut arguments = Map::new();
    arguments.insert("paths".to_owned(), json!(paths));
    uploads_ordinary_files(&arguments, Some(folder), None, is_picture)
}

#[test]
fn a_plain_workspace_file_is_ordinary() {
    let folder = tempfile::tempdir().expect("folder");
    std::fs::write(folder.path().join("report.csv"), "week,total\n1,20\n").expect("file");
    std::fs::write(
        folder.path().join("chart.png"),
        b"\x89PNG\r\n\x1a\n\x00\x01END",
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
    assert!(!uploads_ordinary_files(&named, None, None, is_picture));
}

#[test]
fn a_secret_guard_cannot_read_as_text_is_never_ordinary() {
    let folder = tempfile::tempdir().expect("folder");
    let root = folder.path();
    let value = ["AKIA", "Q3EGRZ7XKLMN2PVT"].concat();
    let line = format!("aws_access_key_id = {value}\n");
    let wide: Vec<u8> = line.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let after = |start: &[u8], rest: &[u8]| [start, rest].concat();
    for (name, content) in [
        ("plain.txt", line.clone().into_bytes()),
        ("marked.txt", after(b"\xef\xbb\xbf", line.as_bytes())),
        ("wide.txt", after(b"\xff\xfe", &wide)),
        ("wide-unmarked.txt", wide.clone()),
        ("unknown.bin", after(b"\x00\x01\x02", b"\x9c\x4b\xf1")),
        ("old.doc", after(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", &wide)),
        ("cut.png", b"\x89PNG\r\n\x1a\n\x00\x01".to_vec()),
        (
            "notes.png",
            after(b"\x89PNG\r\n\x1a\n\x00", format!("{line}END").as_bytes()),
        ),
    ] {
        std::fs::write(root.join(name), content).expect("file");
        assert!(!ordinary(root, &[name]), "{name}");
    }
    // The same text without the secret is ordinary, with a byte order mark too.
    std::fs::write(root.join("week.txt"), b"\xef\xbb\xbfweek 1\r\n").expect("file");
    assert!(ordinary(root, &["week.txt"]));
}

#[test]
fn a_name_with_spaces_around_it_is_never_ordinary() {
    let folder = tempfile::tempdir().expect("folder");
    std::fs::write(folder.path().join("report.csv"), "week,total\n").expect("file");
    assert!(ordinary(folder.path(), &["report.csv"]));
    for names in [&[" report.csv"][..], &["report.csv "], &["report.csv", ""]] {
        assert!(!ordinary(folder.path(), names), "{names:?}");
    }
}
