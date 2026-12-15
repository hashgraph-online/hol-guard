//! The checkout fixture and stand-in push verdict the publish-chain test
//! binaries share. Each binary registers the verdict in its own process.
use crate::git_helper_fixture::{evaluate_with_node, FixtureCleanup};
use guard_command::native_command_controls::CompiledNativeCommandControls;
use guard_command::pretool::GitPushRequest;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Every repository and branch the verdict was asked about, and whether the
/// chain creates the branch.
pub static ASKED: Mutex<Vec<(PathBuf, String, bool)>> = Mutex::new(Vec::new());

/// Stands in for the runtime's repository checks: it refuses one branch name.
pub fn verdict(push: &GitPushRequest<'_>) -> bool {
    ASKED.lock().unwrap().push((
        push.repository.to_path_buf(),
        push.branch.to_owned(),
        push.creates_branch,
    ));
    push.git.is_absolute()
        && push.git.file_name().and_then(|name| name.to_str()) == Some("git")
        && push.branch != "refused"
}

pub fn controls(propose: &str) -> CompiledNativeCommandControls {
    let program = guard_command::native_command_program::packaged_command_program().unwrap();
    let mut value = json!({
        "schema":"guard.native-command-control-binding.v1",
        "program_digest":program.program_digest, "catalog_digest":program.catalog_digest,
        "trust_digest":program.trust_digest, "health":"protected", "revision":1,
        "managed_revision":0, "effective_digest":"", "layers":[{
            "schema_version":"1.0.0", "kind":"local-admin", "catalog_digest":program.catalog_digest,
            "global_lockdown":false, "controls":[{"target_kind":"permission",
                "target_id":"command.github.permission.propose-remote", "state":propose}]
        }]
    });
    if propose == "default" {
        value["layers"][0]["controls"] = json!([]);
    }
    let mut binding: guard_contracts::NativeCommandControlBindingV1 =
        serde_json::from_value(value).unwrap();
    binding.effective_digest = binding.compute_effective_digest().unwrap();
    CompiledNativeCommandControls::new(&binding).unwrap()
}

pub fn git(home: &Path, directory: &Path, arguments: &[&str]) {
    let status = std::process::Command::new("git")
        .arg("-C")
        .arg(directory)
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .args(arguments)
        .status()
        .unwrap();
    assert!(status.success(), "git {arguments:?}");
}

pub struct Repository {
    pub home: PathBuf,
    pub primary: PathBuf,
    pub worktree: PathBuf,
    _cleanup: FixtureCleanup,
}

/// `home/org/app` on `main` with a GitHub HTTPS origin, and a linked worktree
/// `home/app-fix` on `fix/lane`.
pub fn repository(label: &str) -> Repository {
    let base = if cfg!(target_os = "macos") {
        PathBuf::from("/tmp")
    } else {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target")
    };
    let home = std::fs::canonicalize(base).unwrap().join(format!(
        "guard-git-publish-{label}-{}-{}",
        std::process::id(),
        crate::unique_nanos::unique_nanos()
    ));
    let cleanup = FixtureCleanup(home.clone());
    let primary = home.join("org/app");
    let worktree = home.join("app-fix");
    std::fs::create_dir_all(&primary).unwrap();
    git(&home, &primary, &["init", "--quiet", "-b", "main"]);
    git(&home, &primary, &["config", "user.name", "Guard Fixture"]);
    git(
        &home,
        &primary,
        &["config", "user.email", "guard-fixture@example.invalid"],
    );
    std::fs::write(primary.join("tracked.txt"), "fixture\n").unwrap();
    git(&home, &primary, &["add", "tracked.txt"]);
    git(&home, &primary, &["commit", "--quiet", "-m", "fixture"]);
    git(
        &home,
        &primary,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/example-org/app.git",
        ],
    );
    let linked = worktree.to_str().unwrap();
    git(
        &home,
        &primary,
        &["worktree", "add", "--quiet", "-b", "fix/lane", linked],
    );
    std::fs::write(primary.join("CONTRIBUTING.md"), "guide\n").unwrap();
    std::fs::write(worktree.join("notes.md"), "notes\n").unwrap();
    Repository {
        home,
        primary,
        worktree,
        _cleanup: cleanup,
    }
}

impl Repository {
    pub fn evaluate_with(
        &self,
        command: &str,
        cwd: &Path,
        controls: &CompiledNativeCommandControls,
    ) -> guard_contracts::PreToolResultV1 {
        evaluate_with_node(
            "codex",
            "PreToolUse",
            &json!({"tool_name":"bash", "tool_input":{"command":command}}),
            Some(controls),
            &self.home,
            cwd.to_str(),
        )
    }

    pub fn decision(&self, command: &str) -> (String, String) {
        let result = self.evaluate_with(command, &self.primary, &controls("default"));
        (result.minimum_action, result.reason_code)
    }
}

impl Repository {
    /// Takes what the verdict was asked about checkouts under this home. The
    /// standalone push path may ask first and then give way to the chain.
    pub fn asked(&self) -> Vec<(String, bool)> {
        let mut asked = ASKED.lock().unwrap();
        let (mine, others) = std::mem::take(&mut *asked)
            .into_iter()
            .partition::<Vec<_>, _>(|(repository, _, _)| repository.starts_with(&self.home));
        *asked = others;
        let mut mine: Vec<_> = mine
            .into_iter()
            .map(|(_, branch, created)| (branch, created))
            .collect();
        mine.dedup();
        mine
    }
}
