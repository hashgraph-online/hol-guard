#![cfg(unix)]
//! `du` options that only pick a unit or shape the printed sizes.
//!
//! macOS `du -g` prints 1 GiB blocks the way `-k` and `-m` print KiB and MiB,
//! and GNU `du` takes `-B`/`--block-size`, `-t`/`--threshold`, `-l`, `-S`,
//! `-0` and `--inodes`. None of them changes which names `du` walks or prints,
//! so a sibling checkout sized with them gets the same decision as with `-h`.
use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use serde_json::json;
use std::path::{Path, PathBuf};

fn write(path: PathBuf, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

/// A home holding `org/app-portal` and a sibling checkout `app-portal-fix`
/// beside `org`. The root stays below the target directory: `$TMPDIR` on
/// macOS resolves under `/private/var`, which the sensitive-root screen
/// rejects.
fn home() -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-du-display-units")
        .join(format!(
            "home-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
    let home = root.join("home");
    write(home.join("Code/org/app-portal/package.json"), "{}\n");
    let sibling = home.join("Code/app-portal-fix");
    write(sibling.join("node_modules/vite/package.json"), "{}\n");
    write(sibling.join("scripts/report.ts"), "export const a = 1;\n");
    write(sibling.join("list.txt"), "scripts\n");
    write(home.join(".ssh/id_rsa"), "not-a-real-key\n");
    std::fs::canonicalize(home).unwrap()
}

fn decision(home: &Path, cwd: &Path, command: &str) -> String {
    evaluate_pre_tool_envelope_with_context(
        "claude-code",
        "PreToolUse",
        &json!({"tool_name": "Bash", "tool_input": {"command": command}}),
        None,
        None,
        home.to_str(),
        cwd.to_str(),
    )
    .minimum_action
}

#[test]
fn display_unit_options_size_a_sibling_checkout() {
    let home = home();
    let portal = home.join("Code/org/app-portal");
    let sibling = home.join("Code/app-portal-fix");
    let sibling = sibling.to_str().unwrap();
    for command in [
        format!("du -sg {sibling}/node_modules"),
        format!("du -sgc {sibling}/scripts {sibling}/node_modules"),
        format!("du -s -g {sibling}/node_modules 2>/dev/null | sort -n"),
        format!("du -sh --block-size=1M {sibling}/node_modules"),
        format!("du -s -B 1K {sibling}/node_modules"),
        format!("du -s -BM {sibling}/node_modules"),
        format!("du -h -d 1 --threshold=1K {sibling}/scripts"),
        format!("du -h -d 1 -t -1M {sibling}/scripts"),
        format!("du -shl {sibling}/node_modules"),
        format!("du -sS --inodes {sibling}/node_modules"),
        format!("du -sh0 {sibling}/node_modules"),
        format!("du -s --count-links --separate-dirs --null {sibling}/node_modules"),
        "du -sg ../../app-portal-fix/node_modules".to_owned(),
    ] {
        assert_eq!(decision(&home, &portal, &command), "allow", "{command}");
    }
}

#[test]
fn display_units_keep_the_review_for_secrets_and_unknown_values() {
    let home = home();
    let portal = home.join("Code/org/app-portal");
    let sibling = home.join("Code/app-portal-fix");
    let sibling = sibling.to_str().unwrap();
    for command in [
        "du -sg ~/.ssh".to_owned(),
        "du -s -B 1M ~/.ssh".to_owned(),
        format!("du -sgL {sibling}/node_modules"),
        format!("du -s -B {sibling}/node_modules"),
        format!("du -s --block-size=x {sibling}/node_modules"),
        format!("du -s --block-size= {sibling}/node_modules"),
        format!("du -s -tq {sibling}/node_modules"),
        format!("du -s --threshold=1Q {sibling}/node_modules"),
        format!("du -s -I x {sibling}/node_modules"),
        format!("du -sgr {sibling}/node_modules"),
        format!("du -sg --files0-from={sibling}/list.txt"),
    ] {
        let seen = decision(&home, &portal, &command);
        assert!(!seen.contains("allow"), "{command}: {seen}");
    }
}
