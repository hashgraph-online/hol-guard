use super::without_redundant_path;
use crate::pretool::{which_on_path, PathContext};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

struct Fixture {
    root: PathBuf,
    session: String,
}

/// A home whose `.cargo/bin` and `.local/bin` are on the session's path
/// behind the system folder, a project, and a folder that is on no path.
fn fixture(name: &str) -> Fixture {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/redundant-path-fixtures")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for folder in [
        "system",
        "home/.cargo/bin",
        "home/.local/bin",
        "home/other/bin",
        "home/project/node_modules/.bin",
    ] {
        std::fs::create_dir_all(root.join(folder)).unwrap();
    }
    let root = std::fs::canonicalize(root).unwrap();
    for program in [
        "system/git",
        "system/ls",
        "home/.cargo/bin/cargo",
        "home/.local/bin/git",
        "home/other/bin/tool",
    ] {
        let path = root.join(program);
        std::fs::write(&path, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let at = |folder: &str| root.join(folder).display().to_string();
    let session = [
        at("system"),
        at("home/.cargo/bin"),
        at("home/.local/bin"),
        at("home/project/node_modules/.bin"),
        "/usr/bin".to_owned(),
        "/tmp".to_owned(),
    ]
    .join(":");
    Fixture { root, session }
}

impl Fixture {
    fn project(&self, command: &str) -> Option<String> {
        self.project_on(command, &self.session)
    }

    fn project_on(&self, command: &str, session: &str) -> Option<String> {
        let environment = guard_contracts::GuardExecutionEnvironmentV1 {
            path: session.to_owned(),
            environment_digest: "0".repeat(64),
            ..Default::default()
        };
        let _scope = which_on_path::session_scope(Some(&environment));
        without_redundant_path(
            command,
            PathContext {
                home_dir: self.root.join("home").to_str(),
                cwd: self.root.join("home/project").to_str(),
                ..PathContext::default()
            },
        )
    }
}

#[test]
fn a_setting_that_repeats_the_session_path_is_dropped() {
    let fixture = fixture("dropped");
    for (command, rest) in [
        (
            "export PATH=\"$HOME/.cargo/bin:$PATH\"; cargo test",
            "cargo test",
        ),
        (
            "export PATH=\"${HOME}/.cargo/bin:${PATH}\" && cargo test",
            "cargo test",
        ),
        ("PATH=~/.cargo/bin:$PATH cargo test", "cargo test"),
        (
            "RUST_LOG=info PATH=$HOME/.cargo/bin:$PATH cargo test",
            "RUST_LOG=info cargo test",
        ),
        (
            "export PATH=$HOME/.cargo/bin:$PATH\ncd rust\ncargo test",
            "cd rust\ncargo test",
        ),
        (
            "cd rust && export PATH=\"$PATH:$HOME/.cargo/bin\" && git status",
            "cd rust && git status",
        ),
        (
            "PATH=~/.cargo/bin:$PATH git log | PATH=~/.cargo/bin:$PATH ls",
            "git log | ls",
        ),
    ] {
        assert_eq!(fixture.project(command).as_deref(), Some(rest), "{command}");
    }
}

#[test]
fn a_setting_that_could_change_a_program_stays() {
    let fixture = fixture("stays");
    for command in [
        // `.local/bin` holds another `git` than the one the session finds.
        "export PATH=\"$HOME/.local/bin:$PATH\"; git status",
        "export PATH=\"$HOME/.local/bin:$PATH\"; ls | xargs git add",
        "export PATH=\"$HOME/.local/bin:$PATH\"; g\"i\"t status",
        "PATH=/usr/bin:$PATH git log | PATH=/usr/bin:$PATH ls",
        // Folders the session does not search, or the project or anyone fills.
        "export PATH=\"$HOME/other/bin:$PATH\"; ls",
        "export PATH=\"$PWD/node_modules/.bin:$PATH\"; ls",
        "export PATH=\"$HOME/project/node_modules/.bin:$PATH\"; ls",
        "export PATH=\"/tmp:$PATH\"; ls",
        "export PATH=\".:$PATH\"; ls",
        "export PATH=\":$PATH\"; ls",
        "export PATH=\"$HOME/.cargo/bin/../../other/bin:$PATH\"; ls",
        // An earlier step fills the folder the later one searches.
        "cp ./ls ~/.cargo/bin/ls; export PATH=\"$HOME/.cargo/bin:$PATH\"; ls",
        "cd ~/.cargo/bin && export PATH=\"$HOME/.cargo/bin:$PATH\" && cargo test",
        // The rest of the path is gone, computed, or not expanded.
        "export PATH=\"$HOME/.cargo/bin\"; ls",
        "export PATH=\"$(pwd):$PATH\"; ls",
        "export PATH='$HOME/.cargo/bin:$PATH'; ls",
        "export PATH=\"~/.cargo/bin:$PATH\"; ls",
        // The value is read, changed again, or read against another home.
        "export PATH=\"$HOME/.cargo/bin:$PATH\"; echo $PATH",
        "export PATH=\"$HOME/.cargo/bin:$PATH\"; read PATH; ls",
        "HOME=/elsewhere; export PATH=\"$HOME/.cargo/bin:$PATH\"; ls",
        // Dropping these would change when the rest runs.
        "ls && export PATH=\"$HOME/.cargo/bin:$PATH\"; git status",
        "ls || export PATH=\"$HOME/.cargo/bin:$PATH\"; git status",
        "export PATH=\"$HOME/.cargo/bin:$PATH\" || git status",
        "export PATH=\"$HOME/.cargo/bin:$PATH\" & git status",
        // Another setting shares the word list.
        "export PATH=\"$HOME/.cargo/bin:$PATH\" LD_PRELOAD=x; ls",
        "export PATH=\"$HOME/.cargo/bin:$PATH\"",
        "ls",
    ] {
        assert_eq!(fixture.project(command), None, "{command}");
    }
}

#[test]
fn a_session_path_with_a_relative_folder_is_not_compared() {
    let fixture = fixture("relative");
    let command = "export PATH=\"$HOME/.cargo/bin:$PATH\"; cargo test";
    for extra in ["", ".", "node_modules/.bin"] {
        let session = format!("{}:{extra}", fixture.session);
        assert_eq!(fixture.project_on(command, &session), None, "{extra}");
    }
}

#[test]
fn a_folder_anyone_can_write_to_is_not_dropped() {
    let fixture = fixture("open");
    let command = "export PATH=\"$HOME/.cargo/bin:$PATH\"; cargo test";
    assert!(fixture.project(command).is_some());
    std::fs::set_permissions(
        fixture.root.join("home/.cargo/bin"),
        std::fs::Permissions::from_mode(0o777),
    )
    .unwrap();
    assert_eq!(fixture.project(command), None);
}
