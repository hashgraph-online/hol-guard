#![cfg(windows)]
//! `cd dashboard && ~/.bun/bin/bun <installed entry> build 2>&1 | tail -15`
//! is the build Bun's installer instructions spell. The Windows sink runs the
//! peeled core with no shell, so nothing there would expand the home-spelled
//! program word; the peel refused the whole text and the contained build was
//! never run. The peel now expands that one word from the declared home, as it
//! already does a `cd ~/<dir>` target. Any other `~` spelling keeps the refusal.

use guard_command::pretool::contained_wrapper_plan;
use std::path::{Path, PathBuf};

fn fixture() -> (PathBuf, PathBuf) {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root =
        std::env::temp_dir().join(format!("guard-home-program-{}-{nonce}", std::process::id()));
    let home = root.join("home");
    let workspace = root.join("work");
    std::fs::create_dir_all(home.join(".bun/bin")).unwrap();
    std::fs::write(home.join(".bun/bin/bun.exe"), b"").unwrap();
    std::fs::create_dir_all(workspace.join("dashboard/node_modules/vite/bin")).unwrap();
    (home, workspace)
}

fn plan(
    command: &str,
    home: &Path,
    workspace: &Path,
) -> guard_command::pretool::ContainedWrapperPlan {
    contained_wrapper_plan(
        command,
        workspace.to_str().unwrap(),
        None,
        home.to_str(),
        None,
    )
}

#[test]
fn a_home_spelled_program_after_cd_is_peeled_as_the_path_it_names() {
    let (home, workspace) = fixture();
    for (command, program, tail) in [
        (
            "cd dashboard && ~/.bun/bin/bun node_modules/vite/bin/vite.js build 2>&1 | tail -15",
            ".bun/bin/bun",
            15,
        ),
        (
            "cd dashboard && ~/.bun/bin/bun.exe node_modules/vite/bin/vite.js build",
            ".bun/bin/bun.exe",
            0,
        ),
    ] {
        let planned = plan(command, &home, &workspace);
        assert_eq!(planned.refusal, None, "{command}");
        let core = planned.plan.expect(command);
        let expected = home.join(program).to_string_lossy().into_owned();
        let words = shlex_words(&core.core);
        assert_eq!(words[0], expected, "{command}");
        assert_eq!(
            words[1..],
            ["node_modules/vite/bin/vite.js", "build"],
            "{command}"
        );
        assert!(core.directory.ends_with("dashboard"), "{command}");
        assert_eq!(
            core.output.map_or(0, |output| output.count),
            tail,
            "{command}"
        );
    }
}

#[test]
fn other_home_spellings_after_cd_keep_the_refusal() {
    let (home, workspace) = fixture();
    for command in [
        // `..` would name a file outside the directory the spelling shows.
        "cd dashboard && ~/../other/bun node_modules/vite/bin/vite.js build",
        // The same parent step and a drive spelled the way Windows reads them.
        r"cd dashboard && ~/..\other\bun.exe node_modules/vite/bin/vite.js build",
        "cd dashboard && ~/C:/tools/bun.exe node_modules/vite/bin/vite.js build",
        // Another user's home and the directory stack are not the declared home.
        "cd dashboard && ~other/.bun/bin/bun node_modules/vite/bin/vite.js build",
        "cd dashboard && ~+/bun node_modules/vite/bin/vite.js build",
        // Only the program word is expanded, never an argument.
        "cd dashboard && node ~/.bun/entry.js build",
        // A bare `~` names no program.
        "cd dashboard && ~/ node_modules/vite/bin/vite.js build",
    ] {
        let planned = plan(command, &home, &workspace);
        assert!(planned.plan.is_none(), "{command}");
        assert!(planned.refusal.is_some(), "{command}");
    }
    // With no declared home there is nothing to expand from.
    let planned = contained_wrapper_plan(
        "cd dashboard && ~/.bun/bin/bun node_modules/vite/bin/vite.js build",
        workspace.to_str().unwrap(),
        None,
        None,
        None,
    );
    assert!(planned.plan.is_none());
}

/// The core's words as POSIX single quoting spells them back.
fn shlex_words(core: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    let mut started = false;
    for character in core.chars() {
        match character {
            '\'' => {
                quoted = !quoted;
                started = true;
            }
            ' ' if !quoted => {
                if started {
                    words.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            _ => {
                word.push(character);
                started = true;
            }
        }
    }
    if started {
        words.push(word);
    }
    words
}
