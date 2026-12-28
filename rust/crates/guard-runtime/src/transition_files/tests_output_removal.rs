use std::fs;

use super::super::output;
use super::Fixture;

#[cfg(any(unix, windows))]
#[test]
fn no_follow_inverse_removal_preserves_symlinked_parent_target() {
    let fixture = Fixture::new();
    let outside = fixture.path("outside");
    fs::create_dir(&outside).unwrap();
    let target = outside.join("user-file");
    fs::write(&target, b"preserve").unwrap();
    #[cfg(unix)]
    let linked = {
        use std::os::unix::fs::PermissionsExt;
        // Even as root, an untrusted group-writable parent must refuse a link.
        // Keep it below a private fixture root, not exposed to other users.
        fs::set_permissions(&fixture.0, fs::Permissions::from_mode(0o700)).unwrap();
        let parent = fixture.path("links");
        fs::create_dir(&parent).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o770)).unwrap();
        assert_ne!(
            fs::metadata(&parent).unwrap().permissions().mode() & 0o022,
            0
        );
        let linked = parent.join("linked");
        std::os::unix::fs::symlink(&outside, &linked).unwrap();
        linked
    };
    #[cfg(windows)]
    let linked = fixture.path("linked");
    #[cfg(windows)]
    {
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&linked)
            .arg(&outside)
            .status()
            .unwrap();
        assert!(status.success());
        use std::os::windows::fs::MetadataExt;
        assert_ne!(
            fs::symlink_metadata(&linked).unwrap().file_attributes() & 0x400,
            0
        );
    }
    let removal = output::remove_no_follow(&linked.join("user-file"));
    #[cfg(windows)]
    fs::remove_dir(&linked).unwrap();
    assert!(removal.is_err());
    assert_eq!(fs::read(&target).unwrap(), b"preserve");
}

#[test]
fn no_follow_output_restores_declared_mode_and_removal_is_idempotent() {
    let fixture = Fixture::new();
    let target = fixture.path("owned-file");
    output::write_no_follow(&target, b"inverse", 0o640).unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"inverse");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o640
        );
    }
    output::remove_no_follow(&target).unwrap();
    output::remove_no_follow(&target).unwrap();
    assert!(!target.exists());
}
