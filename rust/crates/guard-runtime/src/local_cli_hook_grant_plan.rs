//! Read-only grant checks shared by the native sink and the installed launcher.
//! The store is queried separately at both receipts. This command never issues
//! a grant and cannot write a link or change the store.

use crate::local_cli_hook_contained::{grant_capabilities, STATE_CAPABILITIES};
use serde_json::{json, Value};
use std::path::Path;

pub(crate) const LEGACY_FEATURE: &str = "local-cli-hook-grant-plan-v1";
pub(crate) const WIDENING_FEATURE: &str = "local-cli-hook-grant-plan-v2";
pub(crate) const FEATURE: &str = "local-cli-hook-grant-plan-v3";
pub(crate) const COMMAND: &str = "local-cli-hook-grant-plan";

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub(crate) struct ExpectedGrant {
    pub(crate) identity_hash: String,
    pub(crate) capabilities: Vec<String>,
    pub(crate) state_dir: Option<String>,
}

pub(crate) fn expected(grant: &Value, home: &str) -> Option<ExpectedGrant> {
    let identity_hash = grant["identity_hash"].as_str()?.to_owned();
    let capabilities = grant_capabilities(&grant["capabilities"]).ok()?;
    // Use the same shared-directory, secret-path and symlink checks as the
    // sandbox. A rejected state directory still permits a narrower plan.
    #[cfg(unix)]
    let state_dir = if capabilities
        .iter()
        .any(|item| STATE_CAPABILITIES.contains(&item.as_str()))
    {
        guard_command::restricted_pytest::workspace_grant_state_dir(
            grant["name"].as_str()?,
            Path::new(home),
        )
        .and_then(|path| path.to_str().map(str::to_owned))
    } else {
        None
    };
    #[cfg(not(unix))]
    let state_dir = {
        let _ = home;
        None
    };
    Some(ExpectedGrant {
        identity_hash,
        capabilities,
        state_dir,
    })
}

impl ExpectedGrant {
    /// A backend may narrow a grant. Reject malformed plans and any expansion.
    pub(crate) fn stateful(&self, capabilities: &Value) -> Option<bool> {
        capabilities.as_array()?;
        let effective = grant_capabilities(capabilities).ok()?;
        if !effective
            .iter()
            .all(|name| self.capabilities.contains(name))
        {
            return None;
        }
        Some(
            effective
                .iter()
                .any(|name| STATE_CAPABILITIES.contains(&name.as_str())),
        )
    }
}

pub(crate) fn state_link<'a>(grant: &'a ExpectedGrant, capabilities: &Value) -> Option<&'a Path> {
    if !grant.stateful(capabilities)? {
        return None;
    }
    let state = Path::new(grant.state_dir.as_deref()?);
    (state.is_absolute()
        && state.file_name().is_some()
        && std::fs::symlink_metadata(state).is_ok_and(|meta| meta.is_dir()))
    .then_some(state)
}

pub(crate) fn unchanged(first: Option<&Value>, now: Option<&Value>) -> bool {
    first == now
}

pub(crate) fn plan(input: &[u8]) -> Result<Value, String> {
    let invalid = "local_cli_grant_plan_invalid";
    if input.len() > 64 * 1024 {
        return Err(invalid.into());
    }
    let request: Value = serde_json::from_slice(input).map_err(|_| invalid)?;
    if request["operation"] == "widening" {
        return Ok(json!({"accepted": widening(&request).is_some()}));
    }
    let first = request.get("first").ok_or(invalid)?;
    let home = request["home"]
        .as_str()
        .filter(|s| Path::new(s).is_absolute())
        .ok_or(invalid)?;
    match request["operation"].as_str() {
        Some("expected") => Ok(json!(expected(first, home).ok_or(invalid)?)),
        Some("recheck") => {
            let now = request.get("now").ok_or(invalid)?;
            // Re-resolve after the second receipt. The home or the state
            // directory may have changed even if the store row did not.
            let confirmed = expected(now, home).filter(|grant| {
                unchanged(Some(first), Some(now))
                    && request.get("state_dir") == Some(&json!(grant.state_dir))
            });
            let mut answer = json!({"unchanged": confirmed.is_some()});
            if let Some(capabilities) = request.get("effective_capabilities") {
                answer["link_state"] = json!(confirmed
                    .as_ref()
                    .and_then(|grant| state_link(grant, capabilities))
                    .is_some());
            }
            Ok(answer)
        }
        _ => Err(invalid.into()),
    }
}

/// Check the digest-bound payload without passing the caller's environment
/// to a second process. A prior resident may supply different reason text.
fn widening(request: &Value) -> Option<()> {
    use crate::local_cli_hook_contained::{
        contained_route, ALLOW_CONTAINED_WITH_GRANT, OUTSIDE_ROOTS_REASON,
    };
    let payload = request.get("payload")?;
    let mut route = contained_route();
    let current = request["current_action"].as_str()?;
    if request["grant_allowed"] != true
        || !(route["minimum_action"] == current
            || (current == "review" && request["current_reason_code"] == OUTSIDE_ROOTS_REASON))
        || payload.as_object()?.len() != 3
        || payload["action"] != ALLOW_CONTAINED_WITH_GRANT
    {
        return None;
    }
    let reason = payload["contained_route"]["reason"].as_str()?;
    route["reason"] = json!(reason);
    let grant = payload.get("contained_grant")?;
    let hash = grant["identity_hash"].as_str()?;
    if reason.is_empty()
        || payload["contained_route"] != route
        || grant.as_object()?.len() != 4
        || grant["cli_id"].as_str()?.is_empty()
        || grant["name"].as_str()?.is_empty()
        || hash.len() != 64
        || !hash
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        || !grant["capabilities"].is_array()
    {
        return None;
    }
    grant_capabilities(&grant["capabilities"]).ok()?;
    Some(())
}
