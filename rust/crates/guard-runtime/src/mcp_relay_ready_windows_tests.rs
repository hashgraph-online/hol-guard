//! The relay settles its workspace the way the direct hook lane does: the
//! realpath spelling, without the `\\?\` prefix `canonicalize` generates on
//! Windows. `mcp_relay_decide` admits each call through the same function, so
//! these cover both relay sites. The spelling rules themselves (the kept
//! prefix for a trailing dot or space, a device name, a long path or a volume
//! GUID) are vectored on every platform in
//! `guard_command::windows_path_spelling`.

use super::settled_directory;

fn system_root() -> String {
    // Always spelled as a drive path, unlike a temporary directory, which a
    // machine may place on a share or spell with the `\\?\` prefix.
    std::env::var("SystemRoot").unwrap()
}

#[test]
fn a_settled_relay_workspace_carries_no_generated_extended_prefix() {
    let settled = settled_directory(&system_root()).unwrap();
    assert!(!settled.starts_with(r"\\?\"), "settled {settled}");
    assert_eq!(settled.as_bytes()[1], b':', "settled {settled}");
}

#[test]
fn a_relay_prefix_the_caller_spelled_survives_settling() {
    let settled = settled_directory(&format!(r"\\?\{}", system_root())).unwrap();
    assert!(settled.starts_with(r"\\?\"), "settled {settled}");
}
