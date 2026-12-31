//! Refresh an already-installed Claude SessionStart hook's daemon bindings
//! under the same installation ownership and publisher as managed adapters.

use std::path::Path;
use std::time::Instant;

use serde_json::json;

use super::claude_settings;
use super::files::{self, Change, Doc, Object};
use super::managed_install_target::{published, stopped, INVALID};
use super::{install_apply, shims_apply, Ctx};
use crate::claude_session_start_contract::{
    session_start_current, session_start_uses_fallback, HookGroupsContract,
};
use crate::claude_session_start_live::{InstalledDaemon, AUTH_TOKEN_FILE};
use crate::codex_hook_identity::current_process_identity;
use crate::pyjson::PyVal;
use crate::transition_files::{with_owned, Budget, OwnedSpec};

pub(crate) enum RefreshResult {
    Refreshed,
    Fallback,
    Failed,
}

pub(crate) struct LiveRefresh<'a> {
    pub(crate) home: &'a Path,
    pub(crate) state_path: &'a Path,
    pub(crate) package_root: &'a str,
    pub(crate) contract: &'a HookGroupsContract,
    pub(crate) session_argv: &'a [String],
    pub(crate) previous_fallback: Option<&'a [String]>,
    pub(crate) daemon_argv: &'a [String],
    pub(crate) daemon: &'a InstalledDaemon,
    pub(crate) deadline: Instant,
}

pub(super) const REFRESH_ACTOR: &str = "adapter.claude-code.refresh_runtime_hook_urls";

impl LiveRefresh<'_> {
    pub(crate) fn run(&self) -> RefreshResult {
        let Some(guard_home) = self.state_path.parent() else {
            return RefreshResult::Fallback;
        };
        let Some((pid, process_identity)) = current_process_identity() else {
            return RefreshResult::Fallback;
        };
        let ctx = Ctx {
            home: self.home.to_path_buf(),
            workspace: None,
            guard_home: guard_home.to_path_buf(),
            home_explicit: false,
            cwd: None,
            user_home: self.home.to_path_buf(),
            env: Default::default(),
            executable_overrides: Default::default(),
            windows: cfg!(windows),
            probes: false,
            caller: Default::default(),
        };
        let spec = OwnedSpec {
            guard_home,
            target: &guard_home.join("managed"),
            actor: REFRESH_ACTOR,
            process_identity: &process_identity,
            pid,
            thread: 1,
            deadline: self.deadline,
            lock_dirs: vec![ctx.guard_home.clone()],
            exclusive_dirs: Vec::new(),
            check_pending: true,
            recover: false,
        };
        let mut may_have_mutated = false;
        let result = with_owned(&spec, &Budget::none(), |owner| {
            let path = self.home.join(&self.contract.settings_path);
            files::within_root(&ctx, self.home, &path, "Claude Code").map_err(stopped)?;
            let Some(before) = files::snapshot(&ctx, &path).map_err(stopped)? else {
                return Ok(false);
            };
            let Some(after) = self.settings_after(&before).map_err(stopped)? else {
                return Ok(false);
            };
            let Some(mode) = files::mode(&ctx, &path) else {
                return Ok(false);
            };
            let dependency =
                shims_apply::identity_dependency(&ctx, &self.state_path.to_string_lossy())
                    .map_err(stopped)?
                    .map_err(|_| INVALID)?;
            let token_dependency = shims_apply::identity_dependency(
                &ctx,
                &guard_home.join(AUTH_TOKEN_FILE).to_string_lossy(),
            )
            .map_err(stopped)?
            .map_err(|_| INVALID)?;
            if !self.daemon.still_current(self.state_path) {
                return Ok(false);
            }
            if Instant::now() >= self.deadline {
                return Ok(false);
            }
            if before == after {
                return Ok(true);
            }
            let change = Change {
                path,
                before: Some(before),
                after: Some(after),
                before_mode: mode,
                after_mode: mode,
                no_follow: true,
            };
            let Some(mut changes) =
                install_apply::payloads(&json!({"files": [change.wire()]})).map_err(stopped)?
            else {
                return Ok(false);
            };
            // The refresh keeps the verified path and its mode. A settings
            // file that needs install-time path or mode normalization can
            // still be handled by the compatibility entry.
            if !changes.first().is_some_and(|file| {
                file["path"].as_str().map(Path::new) == Some(change.path.as_path())
                    && file["after_mode"].as_u64() == Some(u64::from(mode))
            }) {
                return Ok(false);
            }
            changes.insert(0, token_dependency);
            changes.insert(0, dependency);
            if let Some(executable) = &self.daemon.frozen_executable_dependency {
                changes.insert(0, executable.clone());
            }
            let remaining = self
                .deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as u64;
            if remaining == 0 {
                return Ok(false);
            }
            let fields = json!({"transition": {
                "budget": {"inverse_ms": remaining, "hook_ms": remaining},
                "package_roots": [self.package_root],
            }});
            let publication = install_apply::publish_with_boundary(
                changes,
                false,
                fields.as_object().ok_or(INVALID)?,
            )
            .map_err(stopped)?;
            may_have_mutated = !publication.pre_write_refusal;
            published(owner, Some(&publication.answer))?;
            Ok(true)
        });
        match result {
            Ok(true) => RefreshResult::Refreshed,
            Err(_) if may_have_mutated => RefreshResult::Failed,
            Ok(false) | Err(_) => RefreshResult::Fallback,
        }
    }

    fn settings_after(&self, before: &[u8]) -> super::Step<Option<Vec<u8>>> {
        let Ok(settings) = serde_json::from_slice(before) else {
            return Ok(None);
        };
        let matches = match self.previous_fallback {
            Some(fallback) => session_start_uses_fallback(self.contract, &settings, fallback),
            None => session_start_current(self.contract, &settings, self.session_argv),
        };
        if !matches {
            return Ok(None);
        }
        let Some(Ok(mut payload)) = std::str::from_utf8(before).ok().and_then(Object::parse) else {
            return Ok(None);
        };
        let Some((_, PyVal::Dict(hooks))) = payload.entries.iter().find(|(key, _)| key == "hooks")
        else {
            return Ok(None);
        };
        let mut hooks = Doc(hooks.clone());
        claude_settings::sync(
            self.contract,
            &mut hooks,
            self.session_argv,
            self.daemon_argv,
        )?;
        payload.set("hooks", hooks.value());
        Ok(Some(payload.render_document("")?.into_bytes()))
    }
}
