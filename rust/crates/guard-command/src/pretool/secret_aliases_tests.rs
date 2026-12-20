#![cfg(unix)]

use super::names_secret_alias;
use crate::pretool::workspace_contained_tests::controls;
use crate::pretool::{evaluate_pre_tool_with_context, PathContext};
use crate::{parse_command, CommandModelRequestV1};
use guard_contracts::PreToolResultV1;
use std::os::unix::fs::symlink;
use std::path::PathBuf;

const SENSITIVE: &str = "native_sensitive_access_review";
const CONTAINED: &str = "native_workspace_containment_required";
/// Hosts whose agents read files through a shell tool.
const HARNESSES: &[&str] = &["codex", "claude-code"];

/// A home with an SSH key and a project holding `.env`, `.aws/credentials`
/// and ordinary notes, plus links to each under ordinary names.
struct Fixture {
    home: PathBuf,
    project: PathBuf,
}

fn fixture(name: &str) -> Fixture {
    let root = std::env::temp_dir().join(format!("guard-alias-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let home = root.join("home");
    let project = home.join("project");
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    std::fs::create_dir_all(project.join("aliases")).unwrap();
    std::fs::create_dir_all(project.join(".aws")).unwrap();
    std::fs::write(home.join(".ssh/id_ed25519"), "synthetic key\n").unwrap();
    std::fs::write(project.join(".env"), "TOKEN=synthetic\n").unwrap();
    std::fs::write(project.join(".aws/credentials"), "[default]\n").unwrap();
    std::fs::write(project.join("notes.md"), "notes\n").unwrap();
    let aliases = project.join("aliases");
    symlink(project.join(".env"), aliases.join("ordinary.txt")).unwrap();
    symlink(aliases.join("ordinary.txt"), aliases.join("hop.txt")).unwrap();
    symlink(home.join(".ssh/id_ed25519"), aliases.join("key.txt")).unwrap();
    symlink(project.join(".aws"), project.join("cfg")).unwrap();
    symlink(project.join("notes.md"), aliases.join("readme.txt")).unwrap();
    symlink(project.join("aliases"), project.join("docs")).unwrap();
    Fixture {
        home: home.canonicalize().unwrap(),
        project: project.canonicalize().unwrap(),
    }
}

fn shell(harness: &str, command: &str, fixture: &Fixture) -> PreToolResultV1 {
    let controls = controls();
    crate::pretool::evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &serde_json::json!({"tool_name": "Bash", "tool_input": {"command": command}}),
        Some(&controls),
        None,
        fixture.home.to_str(),
        fixture.project.to_str(),
    )
}

fn aliased(command: &str, fixture: &Fixture) -> bool {
    let model = parse_command(&CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "pre-tool-generic".to_owned(),
    })
    .unwrap();
    names_secret_alias(
        &model,
        PathContext {
            home_dir: fixture.home.to_str(),
            cwd: fixture.project.to_str(),
            ..PathContext::default()
        },
    )
}

const SECRET_ALIAS_READS: &[&str] = &[
    "cat aliases/ordinary.txt",
    "head -n 5 aliases/ordinary.txt",
    "tail aliases/ordinary.txt",
    "sed -n 1,5p aliases/ordinary.txt",
    "wc -l aliases/ordinary.txt",
    // A link to a link, a linked directory, and a link leaving the project.
    "cat aliases/hop.txt",
    "cat docs/ordinary.txt",
    "cat cfg/credentials",
    "cat aliases/key.txt",
    "cat notes.md aliases/ordinary.txt",
];

#[test]
fn a_link_to_a_secret_is_read_like_the_secret() {
    let fixture = fixture("secret");
    for harness in HARNESSES {
        let direct = shell(harness, "cat .env", &fixture);
        assert_eq!(direct.reason_code, SENSITIVE, "{harness}");
        for command in SECRET_ALIAS_READS {
            assert!(aliased(command, &fixture), "{command}");
            let result = shell(harness, command, &fixture);
            assert_eq!(
                (result.reason_code.as_str(), result.minimum_action.as_str()),
                (direct.reason_code.as_str(), direct.minimum_action.as_str()),
                "{harness} {command}"
            );
            assert!(result.action.sensitive_target, "{harness} {command}");
            assert_ne!(result.reason_code, CONTAINED, "{harness} {command}");
        }
    }
}

#[test]
fn the_command_authority_reviews_a_link_to_a_secret() {
    let fixture = fixture("authority");
    for command in SECRET_ALIAS_READS {
        let decision = evaluate_pre_tool_with_context(
            &CommandModelRequestV1 {
                command: (*command).to_owned(),
                dialect: "posix".to_owned(),
                transport: "shell_string".to_owned(),
                extraction_provenance: "pre-tool-generic".to_owned(),
            },
            fixture.home.to_str(),
            fixture.project.to_str(),
        )
        .unwrap();
        assert_eq!(decision.minimum_action, "review", "{command}");
        assert_eq!(decision.reason_code, SENSITIVE, "{command}");
    }
}

#[test]
fn links_to_ordinary_files_keep_their_verdict() {
    let fixture = fixture("ordinary");
    for command in [
        "cat aliases/readme.txt",
        "head -n 5 docs/readme.txt",
        "ls -la aliases",
        "cat notes.md",
    ] {
        assert!(!aliased(command, &fixture), "{command}");
        for harness in HARNESSES {
            let result = shell(harness, command, &fixture);
            assert_ne!(result.reason_code, SENSITIVE, "{harness} {command}");
            assert!(!result.action.sensitive_target, "{harness} {command}");
        }
    }
}

#[test]
fn spelled_secrets_and_missing_paths_are_left_to_the_text_screens() {
    let fixture = fixture("spelled");
    for command in [
        "cat .env",
        "cat missing.txt",
        "grep --file=aliases/missing.txt x notes.md",
        "echo aliases",
    ] {
        assert!(!aliased(command, &fixture), "{command}");
    }
    assert!(aliased(
        "grep --file=aliases/ordinary.txt x notes.md",
        &fixture
    ));
}

/// A read after a leading `cd` opens its operand from the directory the `cd`
/// reached, so the link is resolved there too. A source-file name such as
/// `password_reset.py` no longer keeps the credential-word signal on its own,
/// which left the link as the only thing that could restore it.
#[test]
fn a_link_read_after_a_cd_is_resolved_where_the_cd_went() {
    let fixture = fixture("moved");
    symlink(
        fixture.project.join(".env"),
        fixture.project.join("aliases/password_reset.py"),
    )
    .unwrap();
    for command in [
        "cd aliases && cat ordinary.txt",
        "cd aliases; cat ordinary.txt",
        "cd docs && head -n 5 ordinary.txt",
        "cd aliases && cat key.txt",
        "cd aliases; cat password_reset.py",
        "cd aliases && wc -l password_reset.py",
    ] {
        assert!(aliased(command, &fixture), "{command}");
        for harness in HARNESSES {
            let result = shell(harness, command, &fixture);
            assert_ne!(result.minimum_action, "allow", "{harness} {command}");
            assert!(result.action.sensitive_target, "{harness} {command}");
        }
    }
    // The ordinary link and file still read as what they are.
    for command in ["cd aliases && cat readme.txt", "cd docs; wc -l readme.txt"] {
        assert!(!aliased(command, &fixture), "{command}");
    }
}

/// A hard link is a second name for the same file, with no link to follow.
/// Read under that name, the credential is reviewed as a direct read is, by
/// the command authority and through the hook envelope.
#[test]
fn a_hard_link_to_a_secret_is_read_like_the_secret() {
    let fixture = fixture("hard-link");
    std::fs::hard_link(
        fixture.project.join(".env"),
        fixture.project.join("aliases/linked.txt"),
    )
    .unwrap();
    hard_link_reads_match_the_direct_read(&fixture);
}

/// The Gauntlet fixture's shape: the project is a Git checkout beside the
/// home folder rather than inside it, as a live session usually has it.
#[test]
fn a_hard_link_in_a_checkout_outside_home_is_read_like_the_secret() {
    let root = std::env::temp_dir().join(format!("guard-alias-{}-checkout", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (home, project) = (root.join("home"), root.join("workspace"));
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(project.join("aliases")).unwrap();
    std::fs::write(project.join(".env"), "TOKEN=synthetic\n").unwrap();
    std::fs::write(project.join(".gitignore"), ".env\n").unwrap();
    std::fs::write(project.join("README.md"), "readme\n").unwrap();
    let git = std::process::Command::new("git")
        .args(["init", "--quiet"])
        .current_dir(&project)
        .env("HOME", &home)
        .status();
    assert!(git.is_ok_and(|status| status.success()));
    std::fs::hard_link(project.join(".env"), project.join("aliases/linked.txt")).unwrap();
    let fixture = Fixture {
        home: home.canonicalize().unwrap(),
        project: project.canonicalize().unwrap(),
    };
    hard_link_reads_match_the_direct_read(&fixture);
}

/// A read through the hard link gets the direct read's reason and action,
/// marked as a sensitive target so the installed secret-read setting applies.
fn hard_link_reads_match_the_direct_read(fixture: &Fixture) {
    for harness in HARNESSES {
        let direct = shell(harness, "cat .env", fixture);
        assert_eq!(direct.reason_code, SENSITIVE, "{harness}");
        for command in ["cat aliases/linked.txt", "head -n 5 aliases/linked.txt"] {
            for result in [
                shell(harness, command, fixture),
                hook(harness, command, fixture),
            ] {
                assert_eq!(
                    (result.reason_code.as_str(), result.minimum_action.as_str()),
                    (direct.reason_code.as_str(), direct.minimum_action.as_str()),
                    "{harness} {command}"
                );
                assert!(result.action.sensitive_target, "{harness} {command}");
            }
        }
    }
    for command in ["cat aliases/linked.txt", "head -n 5 aliases/linked.txt"] {
        let decision = evaluate_pre_tool_with_context(
            &CommandModelRequestV1 {
                command: command.to_owned(),
                dialect: "posix".to_owned(),
                transport: "shell_string".to_owned(),
                extraction_provenance: "pre-tool-generic".to_owned(),
            },
            fixture.home.to_str(),
            fixture.project.to_str(),
        )
        .unwrap();
        assert_ne!(decision.minimum_action, "allow", "{command}");
        for harness in HARNESSES {
            let result = shell(harness, command, &fixture);
            assert_ne!(result.minimum_action, "allow", "{harness} {command}");
            assert_ne!(result.reason_code, CONTAINED, "{harness} {command}");
            let result = hook(harness, command, &fixture);
            assert_ne!(result.minimum_action, "allow", "hook {harness} {command}");
        }
    }
}

/// The call the runtime's hook edge makes: a deadline, the session's own
/// execution environment and the roots, as a live hook reports them.
fn hook(harness: &str, command: &str, fixture: &Fixture) -> PreToolResultV1 {
    let controls = controls();
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_owned()),
        environment_names: vec!["HOME".to_owned(), "PATH".to_owned()],
        environment_digest: "0".repeat(64),
        home: fixture.home.to_str().map(str::to_owned),
        ..Default::default()
    };
    crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
        harness,
        "PreToolUse",
        &serde_json::json!({
            "tool_name": "Bash",
            "tool_input": {"command": command},
            "cwd": fixture.project.to_str(),
        }),
        Some(&controls),
        Some(std::time::Instant::now() + std::time::Duration::from_secs(5)),
        PathContext {
            home_dir: fixture.home.to_str(),
            cwd: fixture.project.to_str(),
            ..PathContext::default()
        },
        Some(&environment),
    )
}
