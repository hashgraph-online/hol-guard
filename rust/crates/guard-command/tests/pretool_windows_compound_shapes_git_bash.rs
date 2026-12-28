#![cfg(windows)]
//! A folder as Git Bash spells it: `cd /c/work/app && head README.md`.
//!
//! Agents on Windows copy that spelling from `pwd`. It names the folder
//! `C:/work/app` names, so each command takes the answer it takes in the
//! drive spelling, whether that is silence, the sandbox or a review.
use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::json;
use std::path::{Path, PathBuf};

const HARNESSES: [&str; 3] = ["claude-code", "codex", "omp"];

struct Fixture {
    _root: tempfile::TempDir,
    home: PathBuf,
}

fn git(directory: &Path, arguments: &[&str]) {
    let status = std::process::Command::new("git")
        .args([
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=fixture@example.invalid",
        ])
        .args(arguments)
        .current_dir(directory)
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "git {arguments:?}");
}

fn fixture() -> Fixture {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/windows-git-bash");
    std::fs::create_dir_all(&base).unwrap();
    let root = tempfile::Builder::new()
        .prefix("home-")
        .tempdir_in(base)
        .unwrap();
    let text = std::fs::canonicalize(root.path()).unwrap();
    let text = text.to_string_lossy();
    let home = PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(&text));
    std::fs::create_dir_all(home.join("AppData/Local/Temp")).unwrap();
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    std::fs::write(home.join(".ssh/id_ed25519"), "INERT KEY\n").unwrap();
    for name in ["project", "other-project"] {
        let checkout = home.join(name);
        std::fs::create_dir_all(checkout.join("src")).unwrap();
        std::fs::write(checkout.join("README.md"), "# Notes\n").unwrap();
        std::fs::write(checkout.join("src/a.py"), "x = 1\n").unwrap();
        git(&checkout, &["init", "-q"]);
        git(&checkout, &["add", "README.md", "src"]);
        git(&checkout, &["commit", "-q", "-m", "seed"]);
    }
    Fixture { _root: root, home }
}

/// `path` as `C:/…` and as `/c/…`.
fn spellings(path: &Path) -> (String, String) {
    let drive = path.to_string_lossy().replace('\\', "/");
    let letter = drive[..1].to_ascii_lowercase();
    let shell = format!("/{letter}{}", &drive[2..]);
    (drive, shell)
}

fn action(home: &Path, harness: &str, command: &str) -> String {
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap_or_default(),
        environment_digest: "0".repeat(64),
        home: Some(home.to_str().unwrap().to_owned()),
        ..Default::default()
    };
    let project = home.join("project");
    evaluate_pre_tool_envelope_with_execution_context(
        harness,
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        None,
        None,
        PathContext {
            home_dir: home.to_str(),
            cwd: project.to_str(),
            ..PathContext::default()
        },
        Some(&environment),
    )
    .minimum_action
}

/// `command` with `path` for `mark`, quoted where the checkout needs it.
fn named(command: &str, mark: &str, path: &str) -> String {
    let quoted = format!("'{path}'");
    let bare = if path.contains(' ') {
        quoted.as_str()
    } else {
        path
    };
    command
        .replace(&format!("'{mark}'"), &quoted)
        .replace(mark, bare)
}

/// Whether this host has a folder such as `C:\c`, which leaves the Git Bash
/// spelling with two meanings, so that it keeps its review.
fn two_meanings(f: &Fixture) -> bool {
    let (_, shell) = spellings(&f.home);
    f.home
        .ancestors()
        .last()
        .is_some_and(|root| root.join(&shell[1..2]).exists())
}

/// Each command in both spellings, with `P` for the project, `O` for the one
/// beside it and `H` for the home.
fn answers(f: &Fixture, harness: &str, command: &str) -> (String, String) {
    let mut drive = command.to_owned();
    let mut shell = command.to_owned();
    for (mark, path) in [
        ("{P}", f.home.join("project")),
        ("{O}", f.home.join("other-project")),
        ("{H}", f.home.clone()),
    ] {
        let (as_drive, as_shell) = spellings(&path);
        drive = named(&drive, mark, &as_drive);
        shell = named(&shell, mark, &as_shell);
    }
    (
        action(&f.home, harness, &drive),
        action(&f.home, harness, &shell),
    )
}

#[test]
fn a_folder_in_the_git_bash_spelling_is_read_without_review() {
    let f = fixture();
    let mut wrong = Vec::new();
    for harness in HARNESSES {
        for command in [
            "cd {P} && head -3 README.md",
            "cd '{P}' && head -3 README.md",
            "cd {P}/src && head -3 a.py",
            "cd {P} && grep -n Notes README.md | head -5",
            "cd {O} && head -3 README.md",
            "cd {O} && git log --oneline -3",
            "cd {P} && ls -la && cat README.md && git status --short",
        ] {
            let (drive, shell) = answers(&f, harness, command);
            if drive != "allow" || (shell == "allow") == two_meanings(&f) {
                wrong.push(format!("{harness}: {drive} {shell}: {command}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_program_in_a_folder_in_the_git_bash_spelling_takes_the_same_answer() {
    let f = fixture();
    for harness in HARNESSES {
        for command in [
            "cd {P} && python3 src/a.py",
            "cd {P} && python3 - <<'PY'\nprint(1)\nPY",
            "cd {O} && python3 - <<'PY'\nprint(1)\nPY",
            "cd {P}; python3 - <<'PY'\nprint(1)\nPY\nhead -3 README.md",
        ] {
            let (drive, shell) = answers(&f, harness, command);
            if two_meanings(&f) {
                assert_ne!(shell, "allow", "{harness}: {command}");
            } else {
                assert_eq!(shell, drive, "{harness}: {command}");
            }
        }
    }
}

#[test]
fn a_protected_folder_in_the_git_bash_spelling_keeps_its_review() {
    let f = fixture();
    for harness in HARNESSES {
        for command in [
            "cd {H}/.ssh && head -3 id_ed25519",
            "cd {H} && head -3 .ssh/id_ed25519",
            "cd {P} && head -3 ../.ssh/id_ed25519",
            "cd {H}/.ssh && echo x >> authorized_keys",
            "cd {O} && rm -rf src",
            "cd {O} && git show HEAD:README.md > ../.ssh/authorized_keys",
            "cd /c/Windows && echo x > win.ini",
            "cd /c && rm -rf Users",
            "git -C {O} clean -fdx",
            "git -C {O} push --force",
            "head -3 {H}/.ssh/id_ed25519",
        ] {
            let (drive, shell) = answers(&f, harness, command);
            assert_ne!(drive, "allow", "{harness}: {command}");
            assert_ne!(shell, "allow", "{harness}: {command}");
        }
    }
}

/// Bun reads the folder of `--cwd` itself, without Git Bash's help.
#[test]
fn a_folder_handed_to_a_program_is_not_read_as_a_drive() {
    let f = fixture();
    let project = f.home.join("project");
    std::fs::write(
        project.join("package.json"),
        r#"{"name":"fixture","version":"1.0.0","private":true}"#,
    )
    .unwrap();
    std::fs::write(
        project.join("bun.lock"),
        r#"{"lockfileVersion":1,"workspaces":{"":{"name":"fixture"}},"packages":{}}"#,
    )
    .unwrap();
    for harness in HARNESSES {
        let command = "bun install --cwd {P} --frozen-lockfile --ignore-scripts";
        let (drive, shell) = answers(&f, harness, command);
        println!("{harness}: {drive} {shell}");
        assert_ne!(shell, "allow", "{harness}: {command}");
    }
}

/// A spelling Git Bash does not print, or that names no drive, stays unread.
#[test]
fn a_folder_that_only_looks_like_a_drive_keeps_its_review() {
    let f = fixture();
    let (_, shell) = spellings(&f.home.join("project"));
    let upper = format!("/{}{}", shell[1..2].to_ascii_uppercase(), &shell[2..]);
    for folder in [
        upper,
        format!("/{shell}"),
        format!("/mnt{shell}"),
        format!("/cygdrive{shell}"),
        format!("{shell}/../../.ssh"),
    ] {
        for harness in HARNESSES {
            let command = format!("cd {folder} && head -3 README.md");
            assert_ne!(action(&f.home, harness, &command), "allow", "{command}");
        }
    }
}
