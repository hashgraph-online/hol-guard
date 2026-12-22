//! The launch argv under a real bubblewrap, as an unprivileged caller.

use super::*;
use std::process::Command;

const BWRAP: &str = "/usr/bin/bwrap";

/// The composed argv with everything after `--` replaced by `script`, and the
/// whole host bound read-only underneath so the script has a shell and tools.
fn launch(script: &str) -> Command {
    let empty = Path::new("/usr");
    let value = compose(
        Path::new(BWRAP),
        empty,
        empty,
        Path::new("/bin/true"),
        Vec::new(),
        Vec::new(),
        BTreeSet::new(),
        BTreeMap::new(),
        Path::new("/etc/hosts"),
        &"0".repeat(64),
        "/guard-linux-plan",
    )
    .unwrap();
    let argv: Vec<String> = serde_json::from_value(value).unwrap();
    let options = argv.iter().position(|word| word == "--").unwrap();
    let mut command = Command::new(&argv[0]);
    // Ahead of the launch's own mounts, so they land on top of it.
    command
        .args(["--ro-bind", "/", "/"])
        .args(&argv[1..options])
        .args(["--", "/bin/sh", "-c", script]);
    command
}

/// Whether this host lets an unprivileged caller start bubblewrap at all.
/// `GUARD_REQUIRE_BOX` makes its absence a failure, so a run that claims to
/// cover the box cannot pass without it.
fn box_available() -> bool {
    let ready = Command::new(BWRAP)
        .args(["--unshare-all", "--ro-bind", "/", "/", "/bin/true"])
        .status()
        .is_ok_and(|status| status.success());
    assert!(
        ready || std::env::var_os("GUARD_REQUIRE_BOX").is_none(),
        "no box"
    );
    ready
}

#[test]
fn launcher_can_still_remount_every_mount_it_is_given() {
    if !box_available() {
        eprintln!("skipped: bubblewrap cannot start on this host");
        return;
    }
    // The launcher's own first step: remount each mount read-only and noexec.
    let output = launch("mount -o remount,bind,ro,nosuid,noexec /dev/null 2>&1 && echo ok")
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "ok",
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn dev_holds_only_the_fixed_nodes_links_and_shared_memory() {
    if !box_available() {
        eprintln!("skipped: bubblewrap cannot start on this host");
        return;
    }
    let output = launch("LC_ALL=C ls -A /dev | tr '\\n' ' '")
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "fd full null random shm stderr stdin stdout tty urandom zero ",
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
