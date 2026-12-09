//! The `\\?\` spelling `canonicalize` adds on Windows. Python's realpath drops
//! it, and every lane that settles a path the Python side also settles has to
//! spell the same text. The helper is plain string work, so the vectors run on
//! every platform.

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

#[test]
fn a_name_that_ends_in_a_dot_or_space_keeps_the_prefix() {
    // The plain spelling would drop the trailing character and name another
    // directory.
    for resolved in [
        r"\\?\C:\work\proj.",
        r"\\?\C:\work\proj ",
        r"\\?\C:\work.\proj",
    ] {
        assert_eq!(stripped(r"C:\work\proj", resolved), resolved);
    }
}

#[test]
fn a_device_name_keeps_the_prefix() {
    for resolved in [
        r"\\?\C:\work\NUL",
        r"\\?\C:\work\nul.txt",
        r"\\?\C:\work\Com1",
        r"\\?\C:\work\lpt9.log",
        r"\\?\UNC\server\share\AUX",
        "\\\\?\\C:\\work\\COM\u{b9}",
        "\\\\?\\C:\\work\\lpt\u{b3}.txt",
    ] {
        assert_eq!(stripped(r"C:\work\proj", resolved), resolved);
    }
}

#[test]
fn a_name_that_only_resembles_a_device_is_stripped() {
    assert_eq!(
        stripped(r"C:\work", r"\\?\C:\work\console\com10\v1.2\.cache\comx"),
        r"C:\work\console\com10\v1.2\.cache\comx"
    );
    // Only superscript one to three are reserved.
    assert_eq!(
        stripped(r"C:\work", "\\\\?\\C:\\work\\com\u{2074}"),
        "C:\\work\\com\u{2074}"
    );
}

#[test]
fn a_name_with_a_multibyte_character_is_judged_without_panicking() {
    assert_eq!(
        stripped(r"C:\work", "\\\\?\\C:\\work\\a\u{20ac}"),
        "C:\\work\\a\u{20ac}"
    );
}

#[test]
fn a_path_too_long_for_a_plain_spelling_keeps_the_prefix() {
    let long = format!(r"\\?\C:\{}", vec!["d".repeat(40); 7].join(r"\"));
    assert!(long.len() - 4 >= 260);
    assert_eq!(stripped(r"C:\work", &long), long);
    let short = format!(r"\\?\C:\{}", vec!["d".repeat(40); 5].join(r"\"));
    assert!(short.len() - 4 < 260);
    assert_eq!(stripped(r"C:\work", &short), short[4..]);
}

#[test]
fn a_volume_guid_path_has_no_plain_spelling() {
    let volume = r"\\?\Volume{00000000-0000-0000-0000-000000000000}\work";
    assert_eq!(stripped(r"C:\work", volume), volume);
}

#[test]
fn the_path_limit_counts_utf16_units_not_bytes() {
    // 100 three-byte characters are 300 bytes but 100 UTF-16 units.
    let wide = format!(r"\\?\C:\work\{}", "\u{20ac}".repeat(100));
    assert_eq!(stripped(r"C:\work", &wide), wide[4..]);
    // Two hundred and fifty more units pass the limit.
    let too_wide = format!(r"\\?\C:\work\{}", "\u{20ac}".repeat(260));
    assert_eq!(stripped(r"C:\work", &too_wide), too_wide);
}
