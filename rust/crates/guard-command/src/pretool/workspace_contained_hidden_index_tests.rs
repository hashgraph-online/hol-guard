//! Platform-neutral hidden index proof controls and Windows path coverage.

use super::{index_path_metadata, marked_work};
use std::io::ErrorKind;
use std::path::Path;

#[test]
fn malformed_hidden_index_records_and_uncertain_metadata_keep_review() {
    let never = |_: &Path| -> std::io::Result<()> { panic!("malformed path was inspected") };
    for bytes in [
        b"S".as_slice(),
        b"S\0",
        b"S \0",
        b"S no-terminator",
        b"S hidden-\xff.txt\0",
        b"h ../outside\0",
        b"S /absolute\0",
        b"S a/../outside\0",
        b"S good\0\0",
    ] {
        assert!(marked_work(bytes, never), "{bytes:?}");
    }
    assert!(!marked_work(b"", never));
    assert!(!marked_work(b"H ordinary\0", never));
    for kind in [
        ErrorKind::PermissionDenied,
        ErrorKind::InvalidData,
        ErrorKind::Other,
    ] {
        assert!(marked_work(b"S hidden\0", |_| Err(kind.into())));
    }
    assert!(!marked_work(b"S sparse\0", |_| Err(
        ErrorKind::NotFound.into()
    )));
    assert!(marked_work(b"h hidden\0", |_| Err(
        ErrorKind::NotFound.into()
    )));
    assert!(marked_work(b"S present\0", |_| Ok(())));
}

#[test]
fn a_missing_checkout_is_not_a_sparse_omission_but_a_missing_leaf_is() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path();
    std::fs::create_dir(root.join("ordinary")).unwrap();
    assert!(!marked_work(b"S ordinary/omitted\0", |name| {
        index_path_metadata(root, name)
    }));
    assert!(marked_work(b"S omitted\0", |name| {
        index_path_metadata(&root.join("missing-checkout"), name)
    }));
    std::fs::write(root.join("ordinary/present"), b"synthetic").unwrap();
    assert!(marked_work(b"S ordinary/present\0", |name| {
        index_path_metadata(root, name)
    }));
}

#[cfg(windows)]
#[test]
fn windows_hidden_paths_reject_drive_unc_and_backslash_spellings() {
    let never = |_: &Path| -> std::io::Result<()> { panic!("unbound path was inspected") };
    for bytes in [
        b"S C:/outside\0".as_slice(),
        b"S C:relative\0",
        b"S \\\\server\\share\\file\0",
        b"S dir\\child\0",
        b"S \\rooted\0",
        b"S dir\\..\\outside\0",
    ] {
        assert!(marked_work(bytes, never), "{bytes:?}");
    }
    assert!(!marked_work(b"S dir/omitted\0", |path| {
        assert_eq!(path, Path::new("dir/omitted"));
        Err(ErrorKind::NotFound.into())
    }));
}

#[cfg(windows)]
#[test]
fn a_hidden_path_beneath_a_junction_is_not_a_sparse_omission() {
    // Same synthetic junction creation pattern as the existing Windows
    // bound-open integration fixture; both directories stay inside tempdir.
    let fixture = tempfile::tempdir().unwrap();
    let canonical = fixture.path().canonicalize().unwrap();
    let spelling = canonical.to_str().unwrap();
    let root = std::path::PathBuf::from(spelling.strip_prefix(r"\\?\").unwrap_or(spelling));
    let real = root.join("real");
    let junction = root.join("junction");
    std::fs::create_dir(&real).unwrap();
    assert!(!marked_work(b"S real/omitted\0", |name| {
        index_path_metadata(&root, name)
    }));
    let status = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction)
        .arg(&real)
        .status()
        .unwrap();
    assert!(status.success());
    use std::os::windows::fs::MetadataExt;
    let is_reparse = std::fs::symlink_metadata(&junction)
        .unwrap()
        .file_attributes()
        & 0x400
        != 0;
    let review = marked_work(b"S junction/omitted\0", |name| {
        index_path_metadata(&root, name)
    });
    // Unlink the synthetic junction itself before dropping the fixture.
    std::fs::remove_dir(&junction).unwrap();
    assert!(real.is_dir());
    assert!(is_reparse);
    assert!(review);
}
