use super::{planned_without_path, without_redundant_path, without_settings, Plain};
use crate::pretool::{which_on_path, PathContext};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

struct Fixture {
    root: PathBuf,
    session: String,
}

/// A home whose `.cargo/bin` and `.local/bin` are on the session's path
/// behind Guard's package shims and the system folder, a checkout, and a
/// folder that is on no path.
fn fixture(name: &str) -> Fixture {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/redundant-path-fixtures")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for folder in [
        "system",
        "temporary/bin",
        "home/.hol-guard/package-shims/bin",
        "home/.cargo/bin",
        "home/.local/bin",
        "home/.tools/bin",
        "home/other/bin",
        "home/project/.git",
        "home/project/app",
        "home/project/node_modules/.bin",
    ] {
        std::fs::create_dir_all(root.join(folder)).unwrap();
    }
    let root = std::fs::canonicalize(root).unwrap();
    for program in [
        "system/git",
        "system/ls",
        "system/node",
        "home/.hol-guard/package-shims/bin/cargo",
        "home/.cargo/bin/cargo",
        "home/.cargo/bin/rustfmt",
        "home/.local/bin/node",
        "home/.tools/bin/tool",
        "home/other/bin/other",
    ] {
        let path = root.join(program);
        std::fs::write(&path, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::os::unix::fs::symlink(root.join("system"), root.join("system-link")).unwrap();
    let at = |folder: &str| root.join(folder).display().to_string();
    let session = [
        at("home/.hol-guard/package-shims/bin"),
        at("system"),
        at("system-link"),
        at("home/.cargo/bin"),
        at("home/.local/bin"),
        at("home/.tools/bin"),
        at("home/project/node_modules/.bin"),
        at("temporary/bin"),
    ]
    .join(":");
    Fixture { root, session }
}

impl Fixture {
    fn context(&self) -> (String, String) {
        let at = |folder: &str| self.root.join(folder).display().to_string();
        (at("home"), at("home/project/app"))
    }

    fn read(&self, command: &str, session: Option<&str>) -> Option<Plain> {
        let (home, cwd) = self.context();
        let context = PathContext {
            home_dir: Some(&home),
            cwd: Some(&cwd),
            ..PathContext::default()
        };
        without_settings(
            command,
            session,
            context,
            &[self.root.join("temporary")],
            &super::package_shims(context),
        )
    }

    fn text(&self, command: &str) -> Option<String> {
        self.read(command, Some(&self.session))
            .map(|plain| plain.text)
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
            "export PATH=$HOME/.cargo/bin:$PATH\n\ncd rust\ncargo test",
            "cd rust\ncargo test",
        ),
        (
            "cd rust\n\nexport PATH=$HOME/.cargo/bin:$PATH\ncargo test",
            "cd rust\n\ncargo test",
        ),
        (
            "cd rust && export PATH=\"$HOME/.cargo/bin:$PATH\" && git status",
            "cd rust && git status",
        ),
        (
            "PATH=~/.cargo/bin:$PATH git log; PATH=~/.cargo/bin:$PATH ls",
            "git log; ls",
        ),
        (
            "export PATH=\"$HOME/.cargo/bin:$PATH\"; set -e; export MODE=test; ls",
            "set -e; export MODE=test; ls",
        ),
        // Behind `$PATH` it is searched where it already was.
        (
            "export PATH=\"$PATH:$HOME/.local/bin\"; ls ${HOME}/notes .env",
            "ls ${HOME}/notes .env",
        ),
    ] {
        assert_eq!(fixture.text(command).as_deref(), Some(rest), "{command}");
    }
    let linked = format!(
        "PATH={}:$PATH git status",
        fixture.root.join("system-link").display()
    );
    assert_eq!(fixture.text(&linked).as_deref(), Some("git status"));
}

#[test]
fn a_setting_that_could_change_a_program_stays() {
    let fixture = fixture("stays");
    let temporary = format!(
        "PATH={}:$PATH ls",
        fixture.root.join("temporary/bin").display()
    );
    for command in [
        temporary.as_str(),
        // `.local/bin` holds another `node`, which `npm` starts by itself.
        "export PATH=\"$HOME/.local/bin:$PATH\"; node a.js",
        "PATH=$HOME/.local/bin:$PATH npm --version",
        // Folders the session does not search, or the checkout holds.
        "export PATH=\"$HOME/other/bin:$PATH\"; ls",
        "export PATH=\"$PWD/node_modules/.bin:$PATH\"; ls",
        "export PATH=\"$HOME/project/node_modules/.bin:$PATH\"; ls",
        "export PATH=\"$PATH:$HOME/project/node_modules/.bin\"; ls",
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
        // The value is read or changed again, or the home moves.
        "export PATH=\"$HOME/.cargo/bin:$PATH\"; echo $PATH",
        "export PATH=\"$HOME/.cargo/bin:$PATH\"; echo $path",
        "export PATH=\"$HOME/.cargo/bin:$PATH\"; read PATH; ls",
        "export PATH=\"$HOME/.cargo/bin:$PATH\"; printenv",
        "PATH=$HOME/.cargo/bin:$PATH env",
        "export PATH=\"$HOME/.cargo/bin:$PATH\"; export",
        "export PATH=\"$HOME/.cargo/bin:$PATH\"; ls; export -p | head",
        "export PATH=\"$HOME/.cargo/bin:$PATH\"; set | head",
        "export PATH=\"$HOME/.cargo/bin:$PATH\"; which -a git",
        "PATH=\"$PATH:$HOME/.cargo/bin\"; type -Pa git",
        "export PATH=\"$HOME/.cargo/bin:$PATH\"; echo \"$_\"",
        "if true; then\nPATH=$PATH\nfi\nls",
        "hash -p /bin/false sh; PATH=$PATH; sh --version",
        "trap 'ls' DEBUG; export PATH=\"$HOME/.cargo/bin:$PATH\"; git status",
        "if ls; then export PATH=\"$HOME/.cargo/bin:$PATH\"; else ls; fi",
        "HOME=/elsewhere; export PATH=\"$HOME/.cargo/bin:$PATH\"; ls",
        "unset HOME; export PATH=\"$HOME/.cargo/bin:$PATH\"; ls",
        // Dropping these would change when the rest runs, or what it reads.
        "ls && export PATH=\"$HOME/.cargo/bin:$PATH\"; git status",
        "ls || export PATH=\"$HOME/.cargo/bin:$PATH\"; git status",
        "false &&\nPATH=\"$HOME/.cargo/bin:$PATH\"; ls",
        "printf x |\nPATH=\"$HOME/.cargo/bin:$PATH\"; cat",
        "cat <<E; PATH=\"$HOME/.cargo/bin:$PATH\"\nbody\nE\nls",
        "export PATH=\"$HOME/.cargo/bin:$PATH\" || git status",
        "export PATH=\"$HOME/.cargo/bin:$PATH\" & git status",
        "false; export PATH=\"$HOME/.cargo/bin:$PATH\"; echo $?",
        // The shell reads these words another way.
        "'MODE=test' PATH=$HOME/.cargo/bin:$PATH ls",
        "PATH=$HOME/.cargo/bin:$PATH\u{a0}git status",
        "export PATH=\"$HOME/.cargo/bin:$PATH\" LD_PRELOAD=x; ls",
        "export PATH=\"$HOME/.cargo/bin:$PATH\"",
        "ls",
    ] {
        assert_eq!(fixture.text(command), None, "{command}");
    }
}

#[test]
fn a_word_that_names_a_passed_shim_is_told_apart() {
    let fixture = fixture("shim");
    for (rest, passes) in [
        ("cargo test", true),
        ("ls; \"car\"go test", true),
        ("find . -name x | xargs cargo", true),
        ("git status", false),
        ("rustfmt a.rs", false),
    ] {
        let command = format!("export PATH=\"$HOME/.cargo/bin:$PATH\"; {rest}");
        let plain = fixture.read(&command, Some(&fixture.session)).unwrap();
        assert_eq!(plain.passes_shim, passes, "{rest}");
        let command = format!("export PATH=\"$PATH:$HOME/.cargo/bin\"; {rest}");
        let plain = fixture.read(&command, Some(&fixture.session)).unwrap();
        assert!(!plain.passes_shim, "{rest}");
    }
}

#[test]
fn a_session_path_with_a_relative_folder_is_not_compared() {
    let fixture = fixture("relative");
    let command = "export PATH=\"$HOME/.cargo/bin:$PATH\"; cargo test";
    for extra in ["", ".", "node_modules/.bin"] {
        let session = format!("{}:{extra}", fixture.session);
        assert!(fixture.read(command, Some(&session)).is_none(), "{extra}");
    }
}

#[test]
fn a_folder_anyone_can_write_to_is_not_dropped() {
    let fixture = fixture("open");
    let command = "export PATH=\"$HOME/.cargo/bin:$PATH\"; cargo test";
    assert!(fixture.text(command).is_some());
    std::fs::set_permissions(
        fixture.root.join("home/.cargo/bin"),
        std::fs::Permissions::from_mode(0o777),
    )
    .unwrap();
    assert_eq!(fixture.text(command), None);
}

/// Without the session's path nothing is answered, and a sink still plans the
/// text an earlier answer was given for.
#[test]
fn only_a_known_session_path_or_home_answers() {
    let fixture = fixture("unknown");
    let command = "export PATH=\"$HOME/.cargo/bin:$PATH\"; cargo test";
    assert!(fixture.read(command, None).is_some());
    let (home, cwd) = fixture.context();
    let context = PathContext {
        home_dir: Some(&home),
        cwd: Some(&cwd),
        shell_home_matches: true,
        ..PathContext::default()
    };
    assert!(without_redundant_path(command, context).is_none());
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: fixture.session.clone(),
        environment_digest: "0".repeat(64),
        ..Default::default()
    };
    let _scope = which_on_path::session_scope(Some(&environment));
    let other_home = PathContext {
        shell_home_matches: false,
        ..context
    };
    assert!(without_redundant_path(command, other_home).is_none());
    let temporary = "PATH=/tmp:$PATH ls";
    assert!(without_redundant_path(temporary, context).is_none());
    assert!(planned_without_path(temporary, context).is_none());
}
