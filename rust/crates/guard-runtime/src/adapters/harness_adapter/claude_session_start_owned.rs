//! Prepare and publish the compatibility SessionStart refresh for a daemon
//! chosen by the native manager. The installed legacy binding must survive
//! both the initial check and the check under installation ownership.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde_json::{json, Map, Value};

use super::{caller, claude, claude_argv, files, Ctx, LiveRefresh, RefreshResult};
use crate::claude_session_start_contract::{
    contract, session_start_uses_fallback, HookGroupsContract,
};
use crate::claude_session_start_live::{installed_runtime_dependency, verified_installed_daemon};

pub(crate) struct Prepared {
    ctx: Ctx,
    contract: HookGroupsContract,
    fallback: Vec<String>,
    home: PathBuf,
    frozen: bool,
    output: String,
}

impl Prepared {
    pub(crate) fn new(guard_home: &Path, frozen: bool, args: &Map<String, Value>) -> Option<Self> {
        let paths = claude::session_start(args).ok()?;
        let ctx = Ctx::parse(args.get("context")).ok()?;
        if !ctx.home.is_absolute()
            || ctx
                .workspace
                .as_ref()
                .is_some_and(|path| !path.is_absolute())
            || ctx.guard_home != guard_home
            || !ctx.default_home()
            || caller::frozen(&ctx).ok()? != frozen
            || Path::new(paths["guard_home"].as_str()?) != guard_home
            || Path::new(paths["home"].as_str()?) != ctx.home
            || paths["workspace"].as_str().map(Path::new) != ctx.workspace.as_deref()
            || (frozen && !caller::can_rebind(&ctx).ok()?)
        {
            return None;
        }
        let home = fs::canonicalize(&ctx.home).ok()?;
        let contract = contract().ok()?;
        let fallback = claude_argv::python_session_start_argv(&ctx, &contract).ok()?;
        let settings = home.join(&contract.settings_path);
        files::within_root(&ctx, &home, &settings, "Claude Code").ok()?;
        let bytes = files::snapshot(&ctx, &settings).ok()??;
        let settings = serde_json::from_slice(&bytes).ok()?;
        if !session_start_uses_fallback(&contract, &settings, &fallback) {
            return None;
        }
        Some(Self {
            ctx,
            contract,
            fallback,
            home,
            frozen,
            output: paths["output"].as_str()?.to_owned(),
        })
    }

    pub(crate) fn launch_matches(&self, state: &Map<String, Value>, deadline: Instant) -> bool {
        let Some((executable, package_root, version)) = self.identity() else {
            return false;
        };
        let text = |key| state.get(key).and_then(Value::as_str);
        let source = if self.frozen {
            executable
        } else {
            package_root
        };
        version == crate::PACKAGE_VERSION
            && Path::new(executable).is_absolute()
            && Path::new(source).is_absolute()
            && text("executable") == Some(executable)
            && text("source_root") == Some(source)
            && text("package_version") == Some(version)
            && text("runtime_fingerprint").is_some_and(|fingerprint| {
                installed_runtime_dependency(
                    executable,
                    source,
                    version,
                    fingerprint,
                    self.frozen,
                    deadline,
                )
                .is_some()
            })
    }

    pub(crate) fn publish(self, url: &str, deadline: Instant) -> Option<String> {
        let (executable, package_root, version) = self.identity()?;
        let state_path = self.ctx.guard_home.join("daemon-state.json");
        let daemon = verified_installed_daemon(
            &state_path,
            executable,
            package_root,
            version,
            self.frozen,
            deadline,
        )?;
        if daemon.url != url {
            return None;
        }
        let fields = Map::from_iter([(
            "facts".into(),
            json!(json!({"daemon_url": daemon.url}).to_string()),
        )]);
        let facts = claude_argv::facts(&self.ctx, &fields).ok()?;
        let session_argv =
            claude_argv::session_start_argv(&self.ctx, &facts, &self.contract).ok()?;
        if session_argv == self.fallback {
            return None;
        }
        let daemon_argv = claude_argv::daemon_argv(&self.ctx, &facts, &self.contract).ok()?;
        let package_root = if self.frozen {
            Path::new(executable).parent()?.to_str()?
        } else {
            package_root
        };
        let result = LiveRefresh {
            home: &self.home,
            state_path: &state_path,
            package_root,
            contract: &self.contract,
            session_argv: &session_argv,
            previous_fallback: Some(&self.fallback),
            daemon_argv: &daemon_argv,
            daemon: &daemon,
            deadline,
        }
        .run();
        matches!(result, RefreshResult::Refreshed).then_some(self.output)
    }

    fn identity(&self) -> Option<(&str, &str, &str)> {
        Some((
            caller::resolved_executable(&self.ctx).ok()?,
            caller::package_root(&self.ctx).ok()?,
            caller::version(&self.ctx).ok()?,
        ))
    }
}

#[cfg(all(test, unix))]
#[path = "claude_session_start_owned_tests.rs"]
mod tests;
