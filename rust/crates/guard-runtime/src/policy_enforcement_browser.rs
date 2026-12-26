//! BP-T163: a browser MCP call that reaches the hook without the relay gets the browser decision.
//!
//! The relay decides a browser MCP call through the driver profiles and the shipped browser
//! policy, which let routine page work (navigate, read, click, scroll, screenshot) run with no
//! card. A harness that calls the same tool through its hook instead sent it to the generic
//! unreviewed-MCP-tool review, so a snapshot of a local page asked for approval on one route and
//! not on the other. [`routine_browser_call`] asks the same profile and policy
//! (`guard_command::hook_adapter_browser::hook_browser_routine`); the caller then lifts only the
//! generic MCP review. A user's block setting, a custom tool setting, a sensitive target and
//! every other floor still apply. So does a setting of the user's own for unreviewed MCP tools
//! (`mcp_dangerous_tool`): the lift applies only while that setting is the shipped default for
//! the posture or security level, as the relay gives routine page work its allow only when the
//! user set nothing ([`shipped_mcp_tool_setting`]). The hook lifts only a server whose launch it
//! reads from the harness's own MCP configuration (`policy_enforcement_browser_launch.rs`), so a
//! shared-profile or remote-debugging launch keeps its review as on the relay.

pub(crate) use super::browser_launch::own_executable;
use super::browser_launch::{
    claude_code_declares, declared_entries, env_names, server_launches, server_relayed,
};
use crate::browser_cli_session;
use guard_command::browser_cli_driver::{as_mcp_payload, cli_browser_call};
use guard_command::browser_hook_mcp::{
    hook_browser_decision, hook_browser_mcp_call, HookBrowserDecision,
};
use guard_command::browser_product_prompt::product_asked_server;
use guard_command::hook_adapter_browser::{
    hook_browser_launch_args, hook_browser_routine, ServerLaunch,
};
use guard_command::hook_adapter_envelope::EnvelopeRequest;
use guard_command::hook_adapter_paths::PathEnv;
use guard_command::hook_adapter_value::parse_python_json;
use std::collections::BTreeMap;

use super::policy_enforcement_facts::PolicyFacts;
use super::policy_enforcement_helpers::{policy_floor_with_cause_and_delivery, FloorInput};
use super::policy_enforcement_mcp_provider::mcp_tool_name;
use super::policy_enforcement_policy::policy_map_action;
use super::AdmittedPolicySnapshot;
use crate::browser_delegated_task::{DELEGATION_CATEGORY, TRANSFER_CATEGORY};
use crate::browser_fill::hook_types_saved_secret;
use crate::browser_grant_eligibility::grant_tier;
use guard_command::local_supply_chain::{posture_risk_actions, security_level_risk_actions};
use guard_contracts::{NativeHookRequestV1, PreToolResultV1};
use guard_policy_snapshot::EffectiveNativePolicyV3;
use serde_json::Value;

#[path = "policy_enforcement_browser_saved.rs"]
mod saved;
use saved::blocked_or_unknown;

const MCP_TOOL_RISK: &str = "mcp_dangerous_tool";

/// The reason code of a browser call's generic review that only the shipped unreviewed-MCP-tool
/// setting raised to a reapproval. A site grant answers it as it answers the generic review.
pub(crate) const BROWSER_REAPPROVAL_REASON: &str = "native_browser_reapproval_required";

/// The reason code a hook browser call the shipped browser policy allows is reported with.
pub(super) const BROWSER_ROUTINE_REASON: &str = "native_browser_routine";
const BROWSER_ROUTINE_TEXT: &str =
    "A driver profile classified this browser call as routine page work, and Guard's browser policy runs it without a review.";

/// Whether `payload` is a routine browser MCP call the shipped browser policy allows. A payload
/// the hook adapter cannot read is not. The launch lookup reads the payload's `cwd`, or
/// `session_cwd` (the hook envelope's directory) when the payload names none, and the harness's
/// user configuration below `home_dir`, the home the hook reports.
pub(super) fn routine_browser_call(
    payload: &Value,
    harness: &str,
    event: &str,
    session_cwd: Option<&str>,
    home_dir: Option<&str>,
) -> bool {
    if product_asked(payload, harness, session_cwd, home_dir) {
        return true;
    }
    with_hook_request(payload, harness, event, session_cwd, |request, cwd| {
        hook_browser_routine(request, |server| {
            match cli_launch(payload, harness, cwd, home_dir) {
                Some(launch) => launch.map(|launch| vec![launch]),
                None => server_launches(harness, server, cwd, home_dir),
            }
        })
        .unwrap_or(false)
    })
    .unwrap_or(false)
}

/// Whether `payload` names a navigation destination in a browser the product ships, in a mode
/// where the product asks the user about the site itself (BPN-T089). A targetless read cannot use
/// this path. A server of that name in the user's or a project's configuration is some other
/// program, so the call keeps its review. [`lift_unless_held`] then reads Guard's own saved blocks.
fn product_asked(
    payload: &Value,
    harness: &str,
    session_cwd: Option<&str>,
    home_dir: Option<&str>,
) -> bool {
    let Some(server) = product_asked_server(harness, payload) else {
        return false;
    };
    let cwd = payload
        .get("cwd")
        .and_then(Value::as_str)
        .filter(|cwd| !cwd.trim().is_empty())
        .or(session_cwd);
    claude_code_declares(&server, cwd, home_dir) == Some(false)
}

/// The launch arguments the harness's own MCP configuration declares for a hook browser call's
/// server, read as [`routine_browser_call`] reads them from the payload's `cwd` or `session_cwd`.
/// `None` when the hook adapter cannot read the payload, no driver profile names the call, or the
/// lookup finds no readable launch of a package that profile names.
pub(crate) fn hook_launch_args(
    payload: &Value,
    harness: &str,
    event: &str,
    session_cwd: Option<&str>,
    home_dir: Option<&str>,
) -> Option<Vec<String>> {
    with_hook_request(payload, harness, event, session_cwd, |request, cwd| {
        hook_browser_launch_args(request, |server| {
            match cli_launch(payload, harness, cwd, home_dir) {
                Some(launch) => launch.map(|launch| vec![launch]),
                None => server_launches(harness, server, cwd, home_dir),
            }
        })
        .ok()
        .flatten()
    })
    .flatten()
}

/// The names of the environment variables the harness's configuration gives a hook browser call's
/// server, from every entry that declares it. Empty when the lookup cannot read them.
pub(crate) fn hook_launch_env_names(
    payload: &Value,
    harness: &str,
    event: &str,
    session_cwd: Option<&str>,
    home_dir: Option<&str>,
) -> Vec<String> {
    // A driver command names no server entry, so no entry gives it an environment.
    if cli_browser_call(payload).is_some() {
        return Vec::new();
    }
    with_hook_request(payload, harness, event, session_cwd, |request, cwd| {
        let mut names = Vec::new();
        // The adapter names the server; only its environment names are wanted here.
        let _ = hook_browser_launch_args(request, |server| {
            let entries = declared_entries(harness, server, cwd, home_dir);
            names.extend(entries.iter().flatten().flat_map(env_names));
            None
        });
        names
    })
    .unwrap_or_default()
}

/// Whether a hook browser call's server reads as [`hook_launch_args`] reads it and every launch
/// the harness declares for it is wrapped in this runtime's own relay (BP-T065), deciding with
/// `guard_home`.
pub(crate) fn hook_launch_relayed(
    payload: &Value,
    harness: &str,
    event: &str,
    session_cwd: Option<&str>,
    home_dir: Option<&str>,
    guard_home: &std::path::Path,
) -> bool {
    // A driver command starts its browser itself; no relay stands in between.
    if cli_browser_call(payload).is_some() {
        return false;
    }
    with_hook_request(payload, harness, event, session_cwd, |request, cwd| {
        let mut relayed = false;
        let args = hook_browser_launch_args(request, |server| {
            relayed = server_relayed(harness, server, cwd, home_dir, guard_home);
            server_launches(harness, server, cwd, home_dir)
        });
        relayed && matches!(args, Ok(Some(_)))
    })
    .unwrap_or(false)
}

/// Whether every launch the harness declares for a hook browser call's server names one exact
/// version of its package. A bare command, a range, a tag, a remote server and a
/// command-line driver name none.
pub(crate) fn hook_launch_pinned(
    payload: &Value,
    harness: &str,
    event: &str,
    session_cwd: Option<&str>,
    home_dir: Option<&str>,
) -> bool {
    if cli_browser_call(payload).is_some() {
        return false;
    }
    with_hook_request(payload, harness, event, session_cwd, |request, cwd| {
        let mut pinned = false;
        let args = hook_browser_launch_args(request, |server| {
            let launches = server_launches(harness, server, cwd, home_dir)?;
            pinned = !launches.is_empty()
                && launches.iter().all(|launch| {
                    let version = launch.version.as_deref().unwrap_or_default();
                    crate::browser_driver_update::exact_version(version)
                });
            Some(launches)
        });
        pinned && matches!(args, Ok(Some(_)))
    })
    .unwrap_or(false)
}

/// The launch a command-line driver's command stands for (BPN-T087): the outer `None` when
/// `payload` carries no such command, the inner one when Guard does not know its browser.
fn cli_launch(
    payload: &Value,
    harness: &str,
    cwd: Option<&str>,
    home_dir: Option<&str>,
) -> Option<Option<ServerLaunch>> {
    let call = cli_browser_call(payload)?;
    let guard_home = guard_command::browser_guard_origin::current_guard_home();
    let folder = browser_cli_session::command_folder(payload, cwd, home_dir);
    Some(guard_home.and_then(|guard_home| {
        let mode = browser_cli_session::profile_mode(
            &guard_home,
            harness,
            payload,
            folder.as_deref(),
            home_dir,
            &call,
        );
        browser_cli_session::launch(mode)
    }))
}

/// Run `read` with the hook adapter's view of `payload` and the session directory the launch
/// lookup reads: the payload's `cwd`, or `session_cwd` when it names none. `None` when the
/// adapter cannot read the payload.
fn with_hook_request<T>(
    payload: &Value,
    harness: &str,
    event: &str,
    session_cwd: Option<&str>,
    read: impl FnOnce(&EnvelopeRequest<'_>, Option<&str>) -> T,
) -> Option<T> {
    // A driver command is read as the MCP call it makes.
    let command = as_mcp_payload(payload);
    let payload = command.as_ref().unwrap_or(payload);
    let parsed = parse_python_json(&payload.to_string()).ok()?;
    let map = parsed.as_map()?;
    let request = EnvelopeRequest {
        harness,
        event_name: event,
        payload: map,
        workspace: None,
        home_dir: None,
        devin_project_dir: None,
        env: PathEnv::default(),
    };
    let cwd = payload
        .get("cwd")
        .and_then(Value::as_str)
        .filter(|cwd| !cwd.trim().is_empty())
        .or(session_cwd);
    Some(read(&request, cwd))
}

/// Whether a completed call is a routine browser call whose output the browser decision lets
/// through, as [`routine_browser_call`] let the call itself run: no custom setting for the tool,
/// the shipped unreviewed-tool setting, and a routine call to a server launched as the harness's
/// MCP configuration declares. The output scan's own findings still apply.
pub(super) fn routine_browser_output(
    snapshot: &AdmittedPolicySnapshot,
    request: &NativeHookRequestV1,
    harness: &str,
    tool: &str,
) -> bool {
    guard_policy_snapshot::observed_mcp_tool_action(
        &snapshot.effective_policy.mcp_tool_actions,
        harness,
        tool,
    )
    .is_none()
        && shipped_mcp_tool_setting(
            &snapshot.effective_policy,
            snapshot.compiled.harness_risk_actions.get(harness),
        )
        && routine_browser_call(
            &request.payload,
            &request.harness,
            &request.event_name,
            request.cwd.as_deref(),
            Some(request.home_dir.as_str()),
        )
}

/// Whether the unreviewed-MCP-tool setting, global and for `harness_risks` (this harness's
/// own settings), is the shipped default for the snapshot's posture or security level. A value
/// the user chose instead, such as `review` where the default is `require-reapproval`, is the
/// user's own review choice and keeps the generic MCP review on the hook, as on the relay.
pub(super) fn shipped_mcp_tool_setting(
    policy: &EffectiveNativePolicyV3,
    harness_risks: Option<&BTreeMap<String, String>>,
) -> bool {
    let level = security_level_risk_actions(&policy.security_level);
    let posture = posture_risk_actions(&policy.protection_posture);
    let shipped = |action: &String| {
        level.get(MCP_TOOL_RISK) == Some(action)
            || posture
                .as_ref()
                .is_some_and(|table| table.get(MCP_TOOL_RISK) == Some(action))
    };
    policy.risk_actions.get(MCP_TOOL_RISK).is_none_or(shipped)
        && harness_risks
            .and_then(|map| map.get(MCP_TOOL_RISK))
            .is_none_or(shipped)
}

/// Whether the command extensions found nothing that keeps a routine browser call reviewed.
/// Cursor's `beforeMCPExecution` carries the server's launch line as its command, and the
/// package extension records the permission that line would need. That launch is the one the
/// lift checks against the harness's MCP configuration, so a command permission record (one
/// that names no MCP tool) with no uncertainty is no finding for a Cursor MCP call. A record for
/// an MCP tool is an extension's own tool setting and keeps the review, as do any control
/// observation, uncertainty, evaluation error, or a permission record on another harness.
pub(crate) fn extension_evidence_clear(result: &PreToolResultV1) -> bool {
    result.command_extensions.as_ref().is_none_or(|evidence| {
        evidence.evaluation_error.is_none()
            && evidence.binding.uncertainty_count == 0
            && evidence.observations.is_empty()
            && (evidence.permission_observations.is_empty()
                || (result.action.harness == "cursor"
                    && evidence.permission_observations.iter().all(|permission| {
                        permission.mcp_tool.is_none() && permission.uncertainty_reasons.is_empty()
                    })))
    })
}

/// Whether the native result is the generic MCP review (or an allow) that a routine browser call
/// replaces. Any other native finding keeps its own decision.
pub(super) fn liftable(result: &PreToolResultV1) -> bool {
    result.minimum_action == "allow"
        || (result.minimum_action == "review" && result.reason_code == "native_mcp_tool_review")
}

/// Whether `payload` is a browser step whose own risks let a site grant cover it. A script, a read
/// of sign-in data and a takeover of a running browser never are. A task for the tool's own agent
/// is (BPN-T041a), and a transfer may be: the grant itself covers only ordinary uploads. So is typing a saved secret: no grant covers it at the hook,
/// but Guard's relay swaps the value in and decides the call by the secret's own site (BPN-T077).
fn site_grantable(harness: &str, payload: &Value) -> bool {
    let Some(call) = hook_browser_mcp_call(harness, payload) else {
        return false;
    };
    match hook_browser_decision(&call) {
        Some(HookBrowserDecision::Routine) => true,
        Some(HookBrowserDecision::Review(_)) if hook_types_saved_secret(&call) => true,
        Some(HookBrowserDecision::Review(risks)) => {
            let delegated = call.delegates_task();
            [
                "browser_navigation",
                "browser_inspection",
                "browser_interaction",
                TRANSFER_CATEGORY,
            ]
            .into_iter()
            .chain(delegated.then_some(DELEGATION_CATEGORY))
            .any(|category| grant_tier(category, &risks).is_some())
        }
        Some(HookBrowserDecision::GuardOrigin) | None => false,
    }
}

fn asks(action: &str) -> bool {
    matches!(action, "review" | "require-reapproval")
}

/// Whether the shipped unreviewed-MCP-tool setting alone raised the generic review of a browser
/// call to the reapproval `effective`: the same policy without that setting asks for a review at
/// most. A custom setting for the tool, a setting the user chose for the AI tool, the artifact or its
/// publisher, a sensitive target, a changed artifact and an extension's own finding are each some
/// other reason to ask.
pub(super) fn shipped_reapproval(
    snapshot: &AdmittedPolicySnapshot,
    payload: &Value,
    harness: &str,
    result: &PreToolResultV1,
    facts: &PolicyFacts,
    effective: &str,
) -> Result<bool, String> {
    let policy = &snapshot.effective_policy;
    if effective != "require-reapproval"
        || result.minimum_action != "review"
        || !liftable(result)
        || !extension_evidence_clear(result)
        || facts.sensitive_target
        || facts.changed_hash
        || !shipped_mcp_tool_setting(policy, snapshot.compiled.harness_risk_actions.get(harness))
        || !site_grantable(&result.action.harness, payload)
    {
        return Ok(false);
    }
    let tool = mcp_tool_name(payload, harness)?;
    if tool.is_some_and(|tool| {
        guard_policy_snapshot::observed_mcp_tool_action(&policy.mcp_tool_actions, harness, &tool)
            .is_some()
    }) {
        return Ok(false);
    }
    let set = |map, key: &Option<String>| {
        key.as_deref()
            .map_or(Ok(None), |key| policy_map_action(map, key))
    };
    let chosen = [
        snapshot.compiled.harness_actions.get(harness).cloned(),
        set(&policy.artifact_actions, &facts.artifact)?,
        set(&policy.publisher_actions, &facts.publisher)?,
    ];
    if chosen.iter().flatten().any(|action| asks(action)) {
        return Ok(false);
    }
    let (rest, _) = policy_floor_with_cause_and_delivery(
        policy,
        &snapshot.compiled,
        harness,
        result.action.action_type,
        &FloorInput {
            facts,
            reason_code: &result.reason_code,
            prompt_classes: &result.prompt_risk_classes,
            benign_prompt: false,
            package_scripts_disabled: false,
            operator_allowed_mcp_tool: true,
        },
        false,
        false,
    )?;
    Ok(matches!(rest.as_str(), "allow" | "warn" | "review"))
}

/// Record the browser decision on `result`, unless a block the user saved in Guard may cover the
/// call (`policy_enforcement_browser_saved.rs`) or the AI tool still runs an older server
/// ([`lift_unless_stale`]). Whether lifted.
pub(super) fn lift_unless_held(
    result: &mut PreToolResultV1,
    payload: &Value,
    cwd: Option<&str>,
    home_dir: Option<&str>,
) -> bool {
    let harness = result.action.harness.as_str();
    let product = product_asked(payload, harness, cwd, home_dir);
    let event = result.action.event.as_str();
    !blocked_or_unknown(payload, harness, event, cwd, home_dir, product)
        && lift_unless_stale(result, home_dir)
}

/// BP-T023: record the browser decision on `result`, unless the AI tool still runs the browser
/// server it had before connect. The settings file then declares the connected entry while the
/// old server answers the call, so the generic review stays and says to restart the tool. The
/// review keeps its reason code and choices; only its text changes. `home_dir` is the user home
/// the hook reports, whose settings also declared the launch. Whether lifted.
fn lift_unless_stale(result: &mut PreToolResultV1, home_dir: Option<&str>) -> bool {
    let restart = (result.minimum_action == "review")
        .then(|| crate::browser_driver_running::restart_for(&result.action.harness, home_dir))
        .flatten();
    lift_unless_restart(result, restart)
}

/// [`lift_unless_stale`] once the restart text, if any, is known.
pub(super) fn lift_unless_restart(result: &mut PreToolResultV1, restart: Option<String>) -> bool {
    if result.minimum_action == "review" {
        if let Some(text) = restart {
            result.reason = text;
            return false;
        }
    }
    lift(result);
    true
}

/// Whether raising `result` to `effective` leaves the browser decision's own reason standing. A
/// `warn` floor stops nothing and shows nothing, so the reason the call runs is still that one.
/// A stronger floor is the policy's decision and names itself.
pub(super) fn keeps_reason(result: &PreToolResultV1, effective: &str) -> bool {
    effective == "warn"
        && result.minimum_action == "allow"
        && result.reason_code == BROWSER_ROUTINE_REASON
}

/// Record the browser decision on `result`.
pub(super) fn lift(result: &mut PreToolResultV1) {
    result.minimum_action = "allow".into();
    result.policy_action = "allow".into();
    result.decision = "allow".into();
    result.explicitly_benign = true;
    result.reason_code = BROWSER_ROUTINE_REASON.into();
    result.reason = BROWSER_ROUTINE_TEXT.into();
}
