//! BPN-T099: how the team policy keys steer a relayed call's policy (`browser_team_policy.rs`).
//!
//! A refusal comes before any grant or extension choice. The keys belong to the home, not to one
//! subject, so a revalidation's refreshed subject meets the same ones.

use std::borrow::Cow;
use std::path::Path;

use guard_command::effect_decision::GuardAction;
use guard_command::mcp_decision::build_mcp_server_identity;
use guard_contracts::{BrowserAutomationIntentV1, McpToolPolicySubjectV1};
use serde_json::{Map, Value};

use super::{replaced, Ctx};
use crate::browser_grant_scope::{arguments_map, filed_intent, scoped_intent};
use crate::browser_read_sites as read_sites;
use crate::browser_team_policy::{always_asks, quiet, refusal, types_password, Launch};
use crate::browser_team_policy::{ALWAYS_ASK, LISTED};
use crate::guard_config_load::{browser_team_policy, BrowserTeamPolicy};
use crate::mcp_tool_policy_decision::Current;

/// The decision source of a refusal. The settings page is where it is changed, not a card.
pub(crate) const SOURCE: &str = "browser-team-policy";

/// The team policy one call is judged by, and whether Guard's protocol relay covers its browser.
#[derive(Debug, Clone, Default)]
pub(crate) struct Team {
    pub(crate) policy: BrowserTeamPolicy,
    pub(crate) relayed: bool,
}

/// The policy of the call's home. A caller that shares no memo between passes reads it here, and
/// cannot say that Guard's protocol relay covers the browser.
fn team<'a>(ctx: &'a Ctx) -> Option<Cow<'a, Team>> {
    if let Some(memo) = ctx.memo {
        return memo.team().map(Cow::Borrowed);
    }
    let home = ctx.catalog.map(|catalog| catalog.guard_home)?;
    (!home.is_empty()).then(|| {
        Cow::Owned(Team {
            policy: browser_team_policy(Path::new(home)),
            relayed: false,
        })
    })
}

/// The facts of `subject` the keys read, for a browser call whose home has a policy.
fn facts<'a>(
    ctx: &'a Ctx,
    subject: &McpToolPolicySubjectV1,
    intent: Option<&BrowserAutomationIntentV1>,
) -> Option<(Cow<'a, Team>, Map<String, Value>)> {
    let filed = filed_intent(intent?)?;
    let team = team(ctx)?;
    let arguments = arguments_map(&subject.arguments);
    match scoped_intent(&filed, None, &arguments, &subject.harness, ctx.page_url) {
        Value::Object(fields) => Some((team, fields)),
        _ => None,
    }
}

/// Whether the launch names one exact version of its package.
fn pinned(subject: &McpToolPolicySubjectV1) -> bool {
    let Some(server) = subject.artifact.metadata.get("mcp_server_identity") else {
        return false;
    };
    let text = |key| server.get(key).and_then(Value::as_str);
    text("package_version").is_some_and(crate::browser_driver_update::exact_version)
        || guards_relay(&subject.harness, text("command"), text("args_hash"))
}

/// Whether the launch is Guard's own protocol relay. It decides commands no tool call covers under
/// its own identity, and the driver that sends them met the pin on its own server.
fn guards_relay(harness: &str, command: Option<&str>, args_hash: Option<&str>) -> bool {
    let Ok(own) = std::env::current_exe() else {
        return false;
    };
    let args = crate::browser_relay_cli::relay_words(harness);
    let relay = build_mcp_server_identity("", &own.to_string_lossy(), &args, "stdio", None, &[]);
    let same_program =
        command.is_some_and(|command| Path::new(command).file_name() == own.file_name());
    same_program && args_hash == Some(relay.args_hash.as_str())
}

/// The block a key gives this call, if any.
pub(super) fn refused(
    ctx: &Ctx,
    subject: &McpToolPolicySubjectV1,
    intent: Option<&BrowserAutomationIntentV1>,
    current: &Current,
) -> Option<Current> {
    let (team, fields) = facts(ctx, subject, intent)?;
    let typed = types_password(&fields, &arguments_map(&subject.arguments));
    let (_, line) = refusal(&team.policy, &fields, typed, || Launch {
        relayed: team.relayed,
        pinned: pinned(subject),
    })?;
    Some(replaced(current.clone(), GuardAction::Block, SOURCE, line))
}

/// Answers a review of a routine step on a site the session's read list or a settings list names.
pub(super) fn keep_quiet(
    ctx: &Ctx,
    subject: &McpToolPolicySubjectV1,
    intent: Option<&BrowserAutomationIntentV1>,
    current: Current,
) -> Current {
    if current.action != GuardAction::Review {
        return current;
    }
    if read_sites::covers(subject, intent, &current.risk_categories, ctx.page_url) {
        let allow = GuardAction::Allow;
        return replaced(current, allow, "temporary-mcp-grant", read_sites::SUMMARY);
    }
    if !facts(ctx, subject, intent)
        .is_some_and(|(team, fields)| quiet(&team.policy, &fields, &current.risk_categories))
    {
        return current;
    }
    replaced(current, GuardAction::Allow, "temporary-mcp-grant", LISTED)
}

/// Raises a high-stakes step to an approval of its own. A one-time or exact approval settles it.
pub(super) fn always_ask(
    ctx: &Ctx,
    subject: &McpToolPolicySubjectV1,
    intent: Option<&BrowserAutomationIntentV1>,
    current: Current,
) -> Current {
    let weaker = matches!(
        current.action,
        GuardAction::Allow | GuardAction::Warn | GuardAction::Review
    );
    if !weaker
        || !facts(ctx, subject, intent)
            .is_some_and(|(team, fields)| always_asks(&team.policy, &fields))
    {
        return current;
    }
    replaced(
        current,
        GuardAction::RequireReapproval,
        "heuristic",
        ALWAYS_ASK,
    )
}

#[cfg(test)]
#[path = "mcp_tool_policy_team_tests.rs"]
mod tests;
