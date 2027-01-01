use super::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn environment(home: &Path) -> guard_contracts::GuardExecutionEnvironmentV1 {
    guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap(),
        environment_names: vec![
            "HOME".to_owned(),
            "PATH".to_owned(),
            "GIT_CONFIG_NOSYSTEM".to_owned(),
        ],
        environment_digest: "0".repeat(64),
        home: Some(home.to_string_lossy().into_owned()),
        git_pager_disabled: false,
        pager_disabled: false,
        xdg_config_home: None,
        git_config_no_system: true,
        ..Default::default()
    }
}

/// A real repository whose configuration the probe cannot read.
///
/// `git init` leaves a repository this host's own Git trusts, so the launch
/// the proof needs is genuine: the home, the working directory, the
/// environment and the Git binary all check out. The configuration file then
/// gets an unterminated section header, which makes every `git config` read
/// exit non-zero without naming a key. That is the one answer the proof has
/// to tell apart from a helper: nothing was found against the read, and
/// nothing could be.
struct Fixture {
    root: PathBuf,
    declared: PathBuf,
    repo: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let fixture = Self::initialised();
        let config = fixture.repo.join(".git").join("config");
        let mut text = fs::read_to_string(&config).unwrap();
        text.push_str("[core\n");
        fs::write(&config, text).unwrap();
        let unreadable = Command::new("git")
            .args(["--no-pager", "config", "--null", "--get-regexp", "^core\\."])
            .current_dir(&fixture.repo)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", &fixture.declared)
            .output()
            .unwrap();
        assert!(
            !unreadable.status.success(),
            "the fixture must leave the configuration unreadable"
        );
        fixture
    }

    /// A repository whose configuration Git reads without trouble and whose
    /// reply for the probe's own keys runs past the probe's bound.
    ///
    /// `core.fsmonitor` is a helper the probe would refuse the read for if it
    /// ever reached that key. The padding makes sure it does not: the reply
    /// overruns the bound, so the probe comes away having read the
    /// configuration without finishing its checks against it.
    fn with_an_overflowing_configuration() -> Self {
        let fixture = Self::initialised();
        let config = fixture.repo.join(".git").join("config");
        let mut text = fs::read_to_string(&config).unwrap();
        text.push_str(&format!(
            "[core]\n\tfsmonitor = demo-monitor\n[pretty]\n\tpad = {}\n",
            "a".repeat(70_000)
        ));
        fs::write(&config, text).unwrap();
        let reply = Command::new("git")
            .args([
                "--no-pager",
                "config",
                "--null",
                "--get-regexp",
                "^(core\\.fsmonitor|pretty\\..*)$",
            ])
            .current_dir(&fixture.repo)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", &fixture.declared)
            .output()
            .unwrap();
        assert!(
            reply.status.success(),
            "the fixture must leave the configuration readable"
        );
        assert!(
            reply.stdout.len() > 65_536,
            "the fixture must push the reply past the probe's bound"
        );
        fixture
    }

    /// A repository whose configuration never finishes being read.
    ///
    /// An `include` that names a pipe nobody writes to keeps every `git
    /// config` read waiting until the probe's time is up, as a loaded host
    /// does.
    fn with_a_configuration_that_never_answers() -> Self {
        let fixture = Self::initialised();
        let pipe = fixture.root.join("never-answers");
        assert!(Command::new("mkfifo")
            .arg(&pipe)
            .status()
            .unwrap()
            .success());
        let config = fixture.repo.join(".git").join("config");
        let mut text = fs::read_to_string(&config).unwrap();
        text.push_str(&format!("[include]\n\tpath = {}\n", pipe.display()));
        fs::write(&config, text).unwrap();
        fixture
    }

    fn initialised() -> Self {
        let nonce = crate::unique_nanos::unique_nanos();
        let root =
            std::env::temp_dir().join(format!("hg-helper-allow-{}-{nonce}", std::process::id()));
        let declared = root.join("declared");
        let repo = declared.join("repo");
        fs::create_dir_all(&repo).unwrap();
        let mut init = Command::new("git");
        for name in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_COMMON_DIR",
            "GIT_INDEX_FILE",
            "GIT_OBJECT_DIRECTORY",
            "GIT_NAMESPACE",
        ] {
            init.env_remove(name);
        }
        let init = init
            .arg("init")
            .current_dir(&repo)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", &declared)
            .output()
            .unwrap();
        assert!(
            init.status.success(),
            "{}",
            String::from_utf8_lossy(&init.stderr)
        );
        Self {
            root,
            declared,
            repo,
        }
    }

    fn evaluate(
        &self,
        controls: &CompiledNativeCommandControls,
        command: &str,
    ) -> guard_contracts::PreToolResultV1 {
        let declared = self.declared.canonicalize().unwrap();
        let repo = self.repo.canonicalize().unwrap();
        let environment = environment(&declared);
        // Harnesses the read-only containment route serves answer this
        // command by running it contained instead of reviewing it, which is
        // the better outcome and not the one under test. Grok is a harness
        // that route leaves alone, so the review this fix lowers is the
        // result the evaluation actually reaches.
        crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
            "grok",
            "PreToolUse",
            &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
            Some(controls),
            None,
            crate::pretool::PathContext {
                home_dir: declared.to_str(),
                cwd: repo.to_str(),
                ..Default::default()
            },
            Some(&environment),
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn binding(controls: Vec<serde_json::Value>) -> CompiledNativeCommandControls {
    let program = packaged_command_program().unwrap();
    let mut binding: NativeCommandControlBindingV1 = serde_json::from_value(serde_json::json!({
        "schema": "guard.native-command-control-binding.v1",
        "program_digest": program.program_digest, "catalog_digest": program.catalog_digest,
        "trust_digest": program.trust_digest, "health": "protected",
        "revision": 1, "managed_revision": 0, "effective_digest": "",
        "layers": [{
            "schema_version": "1.0.0", "kind": "local-admin",
            "catalog_digest": program.catalog_digest, "global_lockdown": false,
            "controls": controls
        }]
    }))
    .unwrap();
    binding.effective_digest = binding.compute_effective_digest().unwrap();
    CompiledNativeCommandControls::new(&binding).unwrap()
}

fn baseline() -> CompiledNativeCommandControls {
    binding(Vec::new())
}

fn with_enabled_permissions(permission_ids: &[&str]) -> CompiledNativeCommandControls {
    binding(
        permission_ids
            .iter()
            .map(|permission_id| {
                serde_json::json!({
                    "target_kind": "permission",
                    "target_id": permission_id,
                    "state": "enabled"
                })
            })
            .collect(),
    )
}

/// A Git read whose helper configuration the probe could not read runs under
/// the user's explicit Allow.
///
/// Guard asks the checkout what a read would start before letting it run. A
/// configuration it cannot read leaves that question open, which is exactly
/// what the user answered by allowing the read: run it as this checkout
/// configures it. Without the Allow the question stands and the read is
/// reviewed, so the review itself is not what changed.
#[test]
fn an_unreadable_git_configuration_is_settled_by_an_explicit_allow() {
    let fixture = Fixture::new();
    for (command, permission_ids) in [
        ("git diff --check", &["command.git.permission.diff"][..]),
        (
            "git status --short --branch && git log --oneline -5",
            &[
                "command.git.permission.status",
                "command.git.permission.log",
            ][..],
        ),
    ] {
        let reviewed = fixture.evaluate(&baseline(), command);
        assert_eq!(
            reviewed.reason_code, "native_git_helper_context_review",
            "{command}: {}",
            reviewed.reason
        );
        assert_eq!(reviewed.minimum_action, "review", "{command}");

        let allowed = fixture.evaluate(&with_enabled_permissions(permission_ids), command);
        assert_eq!(
            allowed.reason_code, "native_command_explicit_permission_allow",
            "{command}: {}",
            allowed.reason
        );
        assert_eq!(allowed.minimum_action, "allow", "{command}");
        assert!(allowed.explicitly_benign, "{command}");
    }
}

/// An Allow for a different Git read does not settle the command in hand.
///
/// The Allow has to cover every segment before it answers the probe's open
/// question; a permission for some other verb leaves the read unanswered and
/// the review stands.
#[test]
fn an_unrelated_allow_leaves_the_unreadable_configuration_reviewed() {
    let fixture = Fixture::new();
    let result = fixture.evaluate(
        &with_enabled_permissions(&["command.git.permission.log"]),
        "git diff --check",
    );
    assert_eq!(
        result.minimum_action,
        "review",
        "{}",
        result.reason_code.clone()
    );
}

/// A configuration the probe read but could not finish checking is not
/// settled by an explicit allow, through either door.
///
/// Two places let an allow answer a Git read the probe left unproven: the
/// helper-context review, and the read floor, whose `allowable_review` becomes
/// a plain allow rather than read-only containment. A reply that overran the
/// probe's bound is not that question -- a repository can set `core.fsmonitor`
/// beside enough padding to push the reply past the bound, so an allow that
/// settled it would start the monitor the probe never reached. Both doors read
/// `probe_unanswered`, so neither opens here.
///
/// Which of the two refuses it is not the claim. The read floor reaches this
/// command first and asks for the approval again, so the assertion is that the
/// allow did not carry it -- not that one particular door turned it back.
#[test]
fn a_configuration_read_past_the_bound_is_not_settled_by_an_explicit_allow() {
    let fixture = Fixture::with_an_overflowing_configuration();
    let allowed = fixture.evaluate(
        &with_enabled_permissions(&["command.git.permission.status"]),
        "git status --short",
    );
    assert!(
        matches!(
            allowed.minimum_action.as_str(),
            "review" | "require-reapproval" | "deny"
        ),
        "{} -> {} ({})",
        allowed.minimum_action,
        allowed.reason_code,
        allowed.reason
    );
    assert!(!allowed.explicitly_benign);
}

/// A read nobody allowed is held when its configuration was never read.
///
/// Guard's own proof that `git status` only reads covers the command without
/// any permission the user turned on. That proof says nothing about the
/// helpers the repository configures, so it is not the user's answer to the
/// question the probe left open.
fn assert_held_without_a_permission(fixture: &Fixture) {
    for command in [
        "git status --short",
        "git status --short && git status",
        "pwd && git status --short",
    ] {
        for (controls, whose) in [
            (baseline(), "no permission"),
            (
                with_enabled_permissions(&["command.git.permission.log"]),
                "another permission",
            ),
        ] {
            let result = fixture.evaluate(&controls, command);
            assert!(
                matches!(
                    result.minimum_action.as_str(),
                    "review" | "require-reapproval"
                ),
                "{command} with {whose}: {} ({})",
                result.minimum_action,
                result.reason_code
            );
            assert!(!result.explicitly_benign, "{command} with {whose}");
        }
    }
}

#[test]
fn an_unreadable_configuration_holds_a_read_nobody_allowed() {
    assert_held_without_a_permission(&Fixture::new());
}

#[test]
fn a_configuration_that_never_answers_holds_a_read_nobody_allowed() {
    assert_held_without_a_permission(&Fixture::with_a_configuration_that_never_answers());
}

/// One allowed read does not answer for another the user left off.
#[test]
fn an_allowed_read_does_not_carry_one_nobody_allowed() {
    let fixture = Fixture::new();
    for (command, owner) in [
        ("git log --oneline -5 && git status --short", "log"),
        ("git status --short && git log --oneline -5", "log"),
        ("git status --short && git merge-base HEAD main", "status"),
        (
            "git merge-base HEAD main | xargs git log --oneline -5",
            "log",
        ),
    ] {
        let permission = format!("command.git.permission.{owner}");
        let result = fixture.evaluate(&with_enabled_permissions(&[&permission]), command);
        assert_ne!(
            result.minimum_action, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
}

/// The user's own permission for the read still answers the open question,
/// also beside independently proven plumbing or separately authorized
/// plumbing whose effective configuration is still unanswered.
#[test]
fn the_permission_for_the_read_still_settles_an_unreadable_configuration() {
    let fixture = Fixture::new();
    for (command, permission_ids) in [
        ("git status --short", &["command.git.permission.status"][..]),
        (
            "pwd && git status --short",
            &["command.git.permission.status"][..],
        ),
        (
            "git status --short && git merge-base HEAD main",
            &[
                "command.git.permission.status",
                "command.git.permission.ls-files",
            ][..],
        ),
        (
            "git status --short && git ls-files",
            &["command.git.permission.status"][..],
        ),
        (
            "git merge-base HEAD main | xargs git log --oneline -5",
            &[
                "command.git.permission.log",
                "command.git.permission.ls-files",
            ][..],
        ),
    ] {
        let result = fixture.evaluate(&with_enabled_permissions(permission_ids), command);
        assert_eq!(
            result.minimum_action, "allow",
            "{command}: {} ({}); synthetic fixture observations: {:?}",
            result.reason_code, result.reason, result.command_extensions
        );
    }
}

/// A fanout is not permission for an unrelated step, and the child needs
/// its own permission even when the producer is independently safe.
#[test]
fn git_object_fanout_needs_the_childs_own_permission() {
    let fixture = Fixture::new();
    for (command, permissions) in [
        (
            "git merge-base HEAD main | xargs git log --oneline -5",
            &["command.git.permission.status"][..],
        ),
        (
            "git merge-base HEAD main | xargs git log --oneline -5 && git status --short",
            &["command.git.permission.log"][..],
        ),
    ] {
        let result = fixture.evaluate(&with_enabled_permissions(permissions), command);
        assert_ne!(
            result.minimum_action, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
}

/// Multiple applicable observations are independent: a permission for Status
/// cannot answer the same segment's separate Log rule.
#[test]
fn an_enabled_rule_does_not_erase_a_left_off_rule_on_the_same_step() {
    let fixture = Fixture::new();
    let controls = with_enabled_permissions(&["command.git.permission.status"]);
    let result = fixture.evaluate(&controls, "git status --short");
    let mut observations = result.command_extensions.expect("status observations");
    let log = fixture.evaluate(&controls, "git log --oneline -5");
    let mut log = log.command_extensions.expect("log observations");
    assert!(log
        .observations
        .iter()
        .any(|observation| observation.rule_id == "command.git.log"
            && observation.effective_segment_indexes == [0]));
    let model = crate::parse_command(
        &serde_json::from_value(serde_json::json!({"command": "git status --short"})).unwrap(),
    )
    .unwrap();
    let context = crate::pretool::PathContext {
        cwd: fixture.repo.to_str(),
        home_dir: fixture.declared.to_str(),
        ..Default::default()
    };
    let environment = environment(&fixture.declared);
    assert!(controls.user_permits_git_reads(
        &model,
        &[0],
        &observations,
        None,
        context,
        Some(&environment)
    ));
    observations.observations.append(&mut log.observations);
    assert!(!controls.user_permits_git_reads(
        &model,
        &[0],
        &observations,
        None,
        context,
        Some(&environment)
    ));
}
