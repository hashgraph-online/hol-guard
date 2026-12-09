//! The `\\?\` spelling `canonicalize` adds on Windows. Python's realpath drops
//! it, and the pretool judges the workspace as the daemon spells it, so the
//! lane has to settle the same text. The helper is plain string work, so the
//! vectors run on every platform.

use super::strip_generated_extended_prefix;

fn stripped(original: &str, resolved: &str) -> String {
    strip_generated_extended_prefix(original, resolved.to_owned())
}

#[test]
fn a_generated_drive_prefix_is_dropped() {
    assert_eq!(
        stripped(r"C:\work\proj", r"\\?\C:\work\proj"),
        r"C:\work\proj"
    );
    assert_eq!(
        stripped(r"C:/work/proj", r"\\?\C:\work\proj"),
        r"C:\work\proj"
    );
}

#[test]
fn a_generated_unc_prefix_becomes_a_share_path() {
    assert_eq!(
        stripped(r"\\server\share\proj", r"\\?\UNC\server\share\proj"),
        r"\\server\share\proj"
    );
}

#[test]
fn a_prefix_the_caller_spelled_is_kept() {
    assert_eq!(
        stripped(r"\\?\C:\work\proj", r"\\?\C:\work\proj"),
        r"\\?\C:\work\proj"
    );
}

#[test]
fn a_resolved_path_without_the_prefix_is_unchanged() {
    assert_eq!(stripped(r"C:\work\proj", r"C:\work\proj"), r"C:\work\proj");
    assert_eq!(
        stripped("/home/guard/proj", "/home/guard/proj"),
        "/home/guard/proj"
    );
}
