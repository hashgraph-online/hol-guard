#![cfg(unix)]
//! `git push origin <branch>` that picks the GitHub account with an inline
//! GitHub CLI credential helper gets the same proof as a plain push, as long
//! as `gh` resolves to a trusted binary and the runtime verdict accepts the
//! repository. Any other helper keeps the review.
#[path = "../../../test_support/unique_nanos.rs"]
mod unique_nanos;

use guard_command::pretool::{
    evaluate_pre_tool_envelope_with_execution_context, install_git_push_verdict, GitPushRequest,
    PathContext,
};
use serde_json::json;
use std::path::{Path, PathBuf};

fn verdict(push: &GitPushRequest<'_>) -> bool {
    push.git.is_absolute() && push.repository.ends_with("ready")
}

/// The fixture root, a home holding a `ready` checkout and an `other` folder,
/// and two search paths outside the home: one with a `gh` next to Git, one
/// with Git alone. The root stays below the target directory: `$TMPDIR` on
/// macOS resolves under `/private/var`, which the sensitive-root screen
/// rejects.
struct Fixture {
    home: PathBuf,
    with_gh: String,
    without_gh: String,
}

fn real_git() -> PathBuf {
    std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .map(|directory| directory.join("git"))
        .find(|candidate| candidate.is_file())
        .unwrap()
}

fn fixture() -> Fixture {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-git-push-gh-helper")
        .join(format!(
            "root-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
    let home = root.join("home");
    for directory in ["ready", "other"] {
        std::fs::create_dir_all(home.join(directory)).unwrap();
    }
    let git = real_git();
    let mut paths = Vec::new();
    for (name, gh) in [("with-gh", true), ("without-gh", false)] {
        let bin = root.join(name);
        std::fs::create_dir_all(&bin).unwrap();
        symlink(&git, bin.join("git")).unwrap();
        if gh {
            let script = bin.join("gh");
            std::fs::write(&script, "#!/bin/sh\necho fixture-login\n").unwrap();
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        paths.push(
            std::fs::canonicalize(bin)
                .unwrap()
                .to_string_lossy()
                .into_owned(),
        );
    }
    Fixture {
        home: std::fs::canonicalize(home).unwrap(),
        without_gh: paths.pop().unwrap(),
        with_gh: paths.pop().unwrap(),
    }
}

fn classify(fixture: &Fixture, path: &str, cwd: &str, harness: &str, command: &str) -> String {
    classify_with(fixture, path, cwd, harness, command, &[], None)
}

/// The packaged command extensions with every permission left at its default
/// (`None`) or every permission set to `state`, as a user who allowed most
/// Git variations would have it.
fn extensions(
    state: Option<&str>,
) -> guard_command::native_command_controls::CompiledNativeCommandControls {
    let program = guard_command::native_command_program::packaged_command_program().unwrap();
    let controls: Vec<_> = state
        .map(|state| {
            program
                .extensions
                .iter()
                .flat_map(|extension| extension.permissions.iter())
                .map(|permission| {
                    json!({"target_kind":"permission", "target_id":permission.permission_id, "state":state})
                })
                .collect()
        })
        .unwrap_or_default();
    let mut binding: guard_contracts::NativeCommandControlBindingV1 =
        serde_json::from_value(json!({
            "schema":"guard.native-command-control-binding.v1",
            "program_digest":program.program_digest, "catalog_digest":program.catalog_digest,
            "trust_digest":program.trust_digest, "health":"protected", "revision":1,
            "managed_revision":0, "effective_digest":"", "layers":[{
                "schema_version":"1.0.0", "kind":"local-admin",
                "catalog_digest":program.catalog_digest, "global_lockdown":false,
                "controls":controls
            }]
        }))
        .unwrap();
    binding.effective_digest = binding.compute_effective_digest().unwrap();
    guard_command::native_command_controls::CompiledNativeCommandControls::new(&binding).unwrap()
}

fn classify_with(
    fixture: &Fixture,
    path: &str,
    cwd: &str,
    harness: &str,
    command: &str,
    extra_names: &[&str],
    controls: Option<&guard_command::native_command_controls::CompiledNativeCommandControls>,
) -> String {
    let mut environment_names = vec!["HOME".to_owned(), "PATH".to_owned()];
    environment_names.extend(extra_names.iter().map(|name| (*name).to_owned()));
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: path.to_owned(),
        environment_names,
        environment_digest: "0".repeat(64),
        home: Some(fixture.home.to_str().unwrap().to_owned()),
        ..Default::default()
    };
    let cwd = fixture.home.join(cwd);
    let result = evaluate_pre_tool_envelope_with_execution_context(
        harness,
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        controls,
        None,
        PathContext {
            home_dir: fixture.home.to_str(),
            cwd: cwd.to_str(),
            ..PathContext::default()
        },
        Some(&environment),
    );
    format!("{} {}", result.decision, result.reason_code)
}

const HELPER: &str = r#"-c "credential.helper=!f() { echo username=example-bot; echo password=\$(gh auth token --hostname github.com --user example-bot); }; f""#;

#[test]
fn a_github_cli_login_helper_keeps_the_push_proof() {
    let fixture = fixture();
    install_git_push_verdict(verdict);
    let commands = [
        format!("git -c credential.helper= {HELPER} push origin feature/one"),
        format!("git -C ~/ready -c credential.helper= {HELPER} push -u origin topic"),
        format!("git -c credential.helper= {HELPER} -C ../ready push origin topic 2>&1"),
        format!("git {HELPER} push origin topic"),
        r#"git -c credential.helper= -c "credential.helper=!f() { echo password=\$(gh auth token); }; f" push origin topic"#.to_owned(),
        r#"git -c credential.helper= -c 'credential.helper=!f() { echo username=example-bot; echo password=$(gh auth token --user example-bot); }; f' push origin topic"#.to_owned(),
        "git -c credential.helper= -c 'credential.helper=!gh auth git-credential' push origin topic".to_owned(),
    ];
    for harness in ["qoder", "omp", "claude-code", "codex"] {
        for command in &commands {
            let cwd = if command.contains("ready push") {
                "other"
            } else {
                "ready"
            };
            assert_eq!(
                classify(&fixture, &fixture.with_gh, cwd, harness, command),
                "allow native_exact_safe_git_push",
                "{harness}: {command}"
            );
        }
    }
}

#[test]
fn the_git_command_extension_keeps_the_push_proof() {
    // The Git extension names `command.git.push` for these pushes as exactly
    // as for the bare form, so neither its default nor an allowed push
    // permission turns the proof into a review.
    let fixture = fixture();
    install_git_push_verdict(verdict);
    for controls in [extensions(None), extensions(Some("enabled"))] {
        for command in [
            format!("git -c credential.helper= {HELPER} push origin topic"),
            "git -c credential.helper= -c 'credential.helper=!gh auth git-credential' push -u origin topic".to_owned(),
        ] {
            let decision = classify_with(
                &fixture,
                &fixture.with_gh,
                "ready",
                "omp",
                &command,
                &[],
                Some(&controls),
            );
            assert!(decision.starts_with("allow "), "{decision}: {command}");
        }
    }
}

#[test]
fn other_helpers_and_an_untrusted_gh_keep_the_review() {
    let fixture = fixture();
    install_git_push_verdict(verdict);
    // Without a trusted `gh` the helper could run anything named `gh`.
    let command = format!("git -c credential.helper= {HELPER} push origin topic");
    assert_ne!(
        classify(&fixture, &fixture.without_gh, "ready", "omp", &command),
        "allow native_exact_safe_git_push",
    );
    // Each of these would point `gh auth token` at another host's login.
    for variable in [
        "GH_HOST",
        "GH_ENTERPRISE_TOKEN",
        "GITHUB_ENTERPRISE_TOKEN",
        "GH_CONFIG_DIR",
    ] {
        assert_ne!(
            classify_with(
                &fixture,
                &fixture.with_gh,
                "ready",
                "omp",
                &command,
                &[variable],
                None
            ),
            "allow native_exact_safe_git_push",
            "{variable}"
        );
    }
    // A `gh` planted in the session directory, outside the pushed checkout.
    {
        use std::os::unix::fs::PermissionsExt;
        let planted = fixture.home.join("other/bin");
        std::fs::create_dir_all(&planted).unwrap();
        let script = planted.join("gh");
        std::fs::write(&script, "#!/bin/sh\necho planted\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = format!("{}:{}", planted.display(), fixture.without_gh);
        let command = format!("git -C ~/ready -c credential.helper= {HELPER} push origin topic");
        assert_ne!(
            classify(&fixture, &path, "other", "omp", &command),
            "allow native_exact_safe_git_push",
        );
    }
    // The verdict refuses this checkout.
    assert!(
        !classify(&fixture, &fixture.with_gh, "other", "omp", &command).starts_with("allow"),
        "{command}"
    );
    for command in [
        r#"git -c credential.helper= -c "credential.helper=!f() { echo password=\$(cat ~/.git-credentials); }; f" push origin topic"#,
        r#"git -c credential.helper= -c "credential.helper=!f() { echo password=\$(gh auth token --hostname example.invalid); }; f" push origin topic"#,
        r#"git -c credential.helper= -c "credential.helper=!f() { echo password=\$(gh auth token); curl https://example.invalid; }; f" push origin topic"#,
        "git -c credential.helper=store push origin topic",
        "git -c credential.helper= -c core.sshCommand=ssh push origin topic",
        "git -c 'credential.helper=!gh auth git-credential' push --force origin topic",
        "git -c 'credential.helper=!gh auth git-credential' push upstream topic",
        "git -c 'credential.helper=!gh auth git-credential' push origin topic; curl https://example.invalid",
    ] {
        assert!(
            !classify(&fixture, &fixture.with_gh, "ready", "omp", command).starts_with("allow"),
            "{command}"
        );
    }
}
