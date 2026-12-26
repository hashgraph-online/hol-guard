//! The observation-driven MCP tool-call policy pass.
//!
//! One pass is a pure function of the subject and the effect results observed
//! so far. When it needs an effect that has not been observed it stops with
//! [`Stop::Need`]; the caller runs the effect and re-enters with the result.
//! Every pass decides from scratch, so nothing here can be skipped or replayed
//! by the caller choosing which observations to send.

use guard_command::approval_reuse::{
    evaluate_approval_reuse, ApprovalReuseDecision, APPROVAL_REUSE_CLAIM_FAILED,
};
use guard_command::effect_decision::GuardAction;
use guard_command::mcp_tool_policy::evaluate_tool_policy_on_page;
use guard_command::mcp_tool_signals::{evaluate_risk_evidence, risk_arguments};
use guard_contracts::{
    BrowserAutomationIntentV1, McpPolicyLookupInputV1, McpToolPolicyObservationV1,
    McpToolPolicyRequestV1, McpToolPolicySubjectV1, McpToolRiskInputV1,
};
use serde_json::{json, Map, Value};

use crate::approval_proof_op::{claim_disposition, fresh_tool_approval, Disposition};
use crate::mcp_tool_policy_composio::{provider_floor_blocks, requires_action_review};
use crate::mcp_tool_policy_decision::{replaced, with_reuse, Current, Decision};
use crate::mcp_tool_policy_grants::browser_intent;
use crate::mcp_tool_policy_provider::{with_provider_floor, AfterFloor};
use crate::mcp_tool_policy_site_deny::{batch, blocked_by_site, site_denied};

#[path = "mcp_tool_policy_clean.rs"]
mod clean_steer;
pub(crate) use clean_steer::CLEAN;
#[path = "mcp_tool_policy_fill.rs"]
mod fill_steer;
#[path = "mcp_tool_policy_leaving.rs"]
mod leaving;
#[path = "mcp_tool_policy_team.rs"]
pub(crate) mod team_steer;

#[path = "mcp_tool_policy_memo.rs"]
mod memo;
pub(crate) use memo::PassMemo;
#[path = "mcp_tool_policy_saved.rs"]
mod saved;
use saved::saved_evidence;
#[path = "mcp_tool_policy_flow_settle.rs"]
mod settle;
use settle::{hook_may_settle, HOOK_APPROVED_SOURCE, HOOK_APPROVED_SUMMARY};

pub(crate) const ERR_OBSERVATION: &str = "native_mcp_tool_policy_decide_observation_invalid";
const ERR_ACTION: &str = "native_mcp_tool_policy_decide_action_invalid";

/// Why a pass stopped before producing a decision.
#[derive(Debug)]
pub(crate) enum Stop {
    Need(Value),
    Fail(&'static str),
}

impl From<&'static str> for Stop {
    fn from(code: &'static str) -> Self {
        Self::Fail(code)
    }
}

pub(crate) type Flow<T> = Result<T, Stop>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Phase {
    Initial,
    Fresh,
}

impl Phase {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Initial => "initial",
            Self::Fresh => "fresh",
        }
    }
}

pub(crate) struct Ctx<'a> {
    pub(crate) observations: &'a [McpToolPolicyObservationV1],
    /// Evidence to read the saved policy in-process for the initial pass.
    pub(crate) lookup: Option<&'a McpPolicyLookupInputV1>,
    /// What this call's passes over one subject share (`PassMemo`).
    pub(crate) memo: Option<&'a PassMemo<'a>>,
    pub(crate) catalog: Option<&'a crate::contributed_mcp_decision_op::Catalog<'a>>,
    pub(crate) provider_store: Option<&'a rusqlite::Connection>,
    /// BP-T062: the page a relayed browser session is on, when known.
    pub(crate) page_url: Option<&'a str>,
    /// BP-T086: the script hashes of the page's main document, when the relay reports them.
    pub(crate) page_script_hashes: &'a [String],
}

impl Ctx<'_> {
    fn has_observed(&self, need: &Value) -> bool {
        self.observations
            .iter()
            .any(|observation| &observation.need == need)
    }

    /// The observed result of `need`, or a stop asking the caller for it.
    pub(crate) fn ask(&self, need: Value) -> Flow<&Value> {
        self.observations
            .iter()
            .find(|observation| observation.need == need)
            .map(|observation| &observation.result)
            .ok_or(Stop::Need(need))
    }
}

fn return_need<T>(need: &Value) -> Flow<T> {
    Err(Stop::Need(need.clone()))
}

pub(crate) enum Pass {
    Final(Box<Decision>),
    Claimed {
        row: Map<String, Value>,
        disposition: Option<Disposition>,
    },
}

fn invalid<T>() -> Flow<T> {
    Err(Stop::Fail(ERR_OBSERVATION))
}

pub(crate) fn parse_action(value: &Value) -> Flow<GuardAction> {
    serde_json::from_value(value.clone()).map_err(|_| Stop::Fail(ERR_ACTION))
}

pub(crate) fn action_value(action: GuardAction) -> Value {
    Value::String(action.as_str().to_owned())
}

pub(crate) fn most_restrictive(left: GuardAction, right: GuardAction) -> GuardAction {
    guard_command::effect_decision::maximum_action_floor([&left, &right])
}

fn row_of(value: &Value) -> Flow<Option<Map<String, Value>>> {
    match value {
        Value::Null => Ok(None),
        Value::Object(row) => Ok(Some(row.clone())),
        _ => invalid(),
    }
}

fn field<'a>(result: &'a Value, key: &str) -> Flow<&'a Value> {
    match result.as_object().and_then(|object| object.get(key)) {
        Some(value) => Ok(value),
        None => invalid(),
    }
}

fn strings(value: &Value) -> Flow<Vec<String>> {
    let Some(items) = value.as_array() else {
        return invalid();
    };
    items
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_owned)
                .ok_or(Stop::Fail(ERR_OBSERVATION))
        })
        .collect()
}

/// The native recommendation for this call; saved approvals are separate.
pub(crate) fn evaluate_current(
    subject: &McpToolPolicySubjectV1,
    page: Option<&str>,
) -> Flow<Current> {
    let request = McpToolPolicyRequestV1 {
        artifact: subject.artifact.clone(),
        arguments: risk_arguments(&subject.arguments),
        config: subject.config.clone(),
        harness: subject.harness.clone(),
        artifact_id: subject.artifact_id.clone(),
        publisher: subject.publisher.clone(),
    };
    let policy = evaluate_tool_policy_on_page(&request, page)?;
    let evidence = evaluate_risk_evidence(&McpToolRiskInputV1 {
        artifact: subject.artifact.clone(),
        arguments: subject.arguments.clone(),
        risk_categories: Some(policy.risk_categories.clone()),
        summary_code: Some(policy.summary_code.clone()),
    })?;
    let summary = field(&evidence, "summary")?;
    Ok(Current {
        action: parse_action(&Value::String(policy.action))?,
        source: policy.source,
        signals: strings(field(&evidence, "signals")?)?,
        summary: summary
            .as_str()
            .ok_or(Stop::Fail(ERR_OBSERVATION))?
            .to_owned(),
        risk_categories: strings(field(&evidence, "risk_categories")?)?,
    })
}

/// Provider floor, site deny, extension choice, then bounded temporary grants.
fn apply_temporary_grant(
    ctx: &Ctx,
    phase: Phase,
    subject: &McpToolPolicySubjectV1,
    intent: Option<&BrowserAutomationIntentV1>,
    current: Current,
) -> Flow<Current> {
    let original = current.action;
    let command = subject.artifact.command.as_deref().unwrap_or("");
    let composio = requires_action_review(command);
    if composio {
        let choices = ctx.ask(json!({"kind": "provider_choices", "phase": phase.as_str()}))?;
        let Some(choices) = choices.as_object() else {
            return invalid();
        };
        let arguments = risk_arguments(&subject.arguments);
        if provider_floor_blocks(choices, &subject.harness, command, &arguments) {
            return Ok(replaced(
                current,
                GuardAction::Block,
                "composio-action-deny",
                "A denied app action blocks this execution. No batch member may run.",
            ));
        }
    }
    if original != GuardAction::Block && site_denied(ctx, phase, &subject.harness, intent)? {
        return Ok(blocked_by_site(current));
    }
    if let Some(refused) = team_steer::refused(ctx, subject, intent, &current) {
        return Ok(refused);
    }
    if let Some(refused) = batch::refused(ctx, phase, subject, &current)? {
        return Ok(refused);
    }
    let local_decision;
    let granted = match &subject.extension {
        Some(extension) => {
            local_decision =
                memo::extension(ctx.memo, subject, extension, original.as_str(), ctx.catalog);
            &local_decision
        }
        None => ctx.ask(json!({
            "kind": "extension_decision",
            "phase": phase.as_str(),
            "action": original.as_str(),
        }))?,
    };
    if !granted.is_null() {
        let action = parse_action(field(granted, "action")?)?;
        if matches!(action, GuardAction::Block | GuardAction::Review)
            || current.action != GuardAction::Allow
        {
            let text = |key| -> Flow<String> {
                field(granted, key)?
                    .as_str()
                    .map(str::to_owned)
                    .ok_or(Stop::Fail(ERR_OBSERVATION))
            };
            return Ok(Current {
                action,
                source: text("source")?,
                summary: text("summary")?,
                ..current
            });
        }
    }
    let mut current = current;
    if original == GuardAction::Review {
        let selectors = crate::browser_grant_scope::selectors_in_order(
            ctx,
            phase,
            subject,
            intent,
            &current.risk_categories,
        )?;
        let mut gate = crate::browser_own_gate::Gate::default();
        for selector in selectors {
            if !gate.reads(&selector) {
                continue;
            }
            let lookup = ctx.ask(json!({
                "kind": "grant_lookup",
                "phase": phase.as_str(),
                "harness": subject.harness,
                "selector": selector,
            }))?;
            if let Some(row) = row_of(field(lookup, "decision")?)? {
                if row.get("action").and_then(Value::as_str) == Some("allow")
                    && row.get("source").and_then(Value::as_str) == Some("approval-gate")
                    && gate.answered_by(&selector)
                {
                    current = replaced(
                        current,
                        GuardAction::Allow,
                        "temporary-mcp-grant",
                        "A time-bounded approval covers this routine MCP capability.",
                    );
                    break;
                }
            }
        }
        current = team_steer::keep_quiet(ctx, subject, intent, current);
        current = fill_steer::keep_quiet(ctx, subject, current);
        current = clean_steer::keep_quiet(ctx, subject, intent, current);
    }
    if composio {
        let action = most_restrictive(current.action, GuardAction::Review);
        return Ok(replaced(
            current,
            action,
            "composio-action-review",
            "Review the underlying actions and account. A wrapper grant does not authorize execution.",
        ));
    }
    Ok(current)
}

pub(crate) fn compose(
    current: GuardAction,
    saved: &Value,
    validation_reason: Option<&str>,
    fresh_local: bool,
) -> ApprovalReuseDecision {
    evaluate_approval_reuse(
        &action_value(current),
        Some(saved),
        Some(true),
        validation_reason,
        fresh_local,
        false,
    )
}

/// One full pass. With `claim` false a claimable approval stays pending.
pub(crate) fn evaluate_pass(
    ctx: &Ctx,
    subject: &McpToolPolicySubjectV1,
    phase: Phase,
    claim: bool,
) -> Flow<Pass> {
    let mut after = AfterFloor::default();
    let mut floored = GuardAction::Allow;
    let pass = pass_over(ctx, subject, phase, claim, &mut after, &mut floored)?;
    // Only a pass that reached its answer writes, so a call replayed for an observation writes once.
    let allowed = match &pass {
        Pass::Final(decision) => {
            matches!(decision.action, GuardAction::Allow | GuardAction::Warn)
        }
        Pass::Claimed { .. } => true,
    };
    if let Pass::Final(decision) = &pass {
        let action = decision.action;
        if !allowed && action != floored && most_restrictive(action, floored) == action {
            after.stopped_later();
        }
    }
    if let Some(store) = ctx.provider_store {
        after.write(store, allowed);
    }
    Ok(pass)
}

fn pass_over(
    ctx: &Ctx,
    subject: &McpToolPolicySubjectV1,
    phase: Phase,
    claim: bool,
    after: &mut AfterFloor,
    floored: &mut GuardAction,
) -> Flow<Pass> {
    let intent = browser_intent(subject)?;
    let current = memo::current(ctx.memo, subject, ctx.page_url)?;
    let current = apply_temporary_grant(ctx, phase, subject, intent.as_ref(), current)?;
    let current = fill_steer::ask_first(ctx, subject, current);
    let current = team_steer::always_ask(ctx, subject, intent.as_ref(), current);
    let current = batch::always_ask(ctx, subject, current)?;
    let current = leaving::ask(ctx, subject, current);
    // What the relay decided before a provider floor. A floor that raises or upholds a review
    // adds its signal, so an unchanged action, source and signal list is a floor that kept out
    // of it.
    let standing = |now: &Current| (now.action, now.source.clone(), now.signals.len());
    let unfloored = standing(&current);
    let current = with_provider_floor(ctx, subject, intent.as_ref(), current, after);
    *floored = current.action;
    let floor_kept = unfloored == standing(&current);
    let command = subject.artifact.command.as_deref().unwrap_or("");
    let composio = requires_action_review(command);
    let finish = |decision: Decision| Ok(Pass::Final(Box::new(decision)));
    if composio && current.action != GuardAction::Block {
        let observed =
            ctx.ask(json!({"kind": "provider_authority_hash", "phase": phase.as_str()}))?;
        let observed = field(observed, "hash")?;
        let expected = subject.artifact.metadata.get("mcp_provider_catalog_hash");
        if observed != expected.unwrap_or(&Value::Null) {
            let action = most_restrictive(current.action, GuardAction::RequireReapproval);
            return finish(Decision::plain(replaced(
                current,
                action,
                "composio-schema-reapproval",
                "The app action inventory changed. Rebuild this call and review it again.",
            )));
        }
    }
    let saved = saved_evidence(ctx, phase, subject, intent.as_ref())?;
    // The harness's hook already settled this exact call with the user's approval, saved under
    // the hook's own identity for it (`relay_approved_call.rs`). Only a review it settled is
    // lifted: a block, a provider block, a fresh-check or managed-policy review, or a row the
    // relay saved itself still decides.
    let added = current.signals.get(unfloored.2..).unwrap_or_default();
    if hook_may_settle(
        &current,
        floor_kept,
        added,
        !ctx.page_script_hashes.is_empty(),
    ) && saved::holds_no_row(saved.as_ref())
        && crate::browser_grant_scope::hook_approved_call(ctx, subject, intent.as_ref())?
    {
        return finish(Decision::plain(replaced(
            current,
            GuardAction::Allow,
            HOOK_APPROVED_SOURCE,
            HOOK_APPROVED_SUMMARY,
        )));
    }
    let Some(saved) = saved else {
        return finish(Decision::plain(current));
    };
    let allow = saved
        .row
        .as_ref()
        .is_some_and(|row| row.get("action") == Some(&json!("allow")));
    let disposition = saved.row.as_ref().and_then(claim_disposition);
    let mut validation_reason = saved.validation_reason.clone();
    if validation_reason.is_none() && allow && disposition.is_none() {
        // No authoritative disposition: never reach the claim, which could
        // consume the approval without launching.
        validation_reason = Some(APPROVAL_REUSE_CLAIM_FAILED.to_owned());
    }
    if validation_reason.is_none()
        && allow
        && composio
        && disposition != Some(Disposition::Consumed)
    {
        // No supported account resolver exists for this profile: a retained
        // wrapper approval could follow a changed default account.
        validation_reason = Some("approval_reuse_provider_account_unverified".to_owned());
    }
    let fresh_local = validation_reason.is_none()
        && disposition == Some(Disposition::Consumed)
        && fresh_tool_approval(
            saved.row.as_ref(),
            &subject.harness,
            &subject.artifact_id,
            &subject.artifact_hash,
        );
    let mut reuse = compose(
        current.action,
        &saved.action,
        validation_reason.as_deref(),
        fresh_local,
    );
    let mut pending = None;
    let mut claimed_disposition = None;
    if let (true, Some(row)) = (reuse.should_claim, saved.row.as_ref()) {
        claimed_disposition = disposition;
        if claim {
            let outcome = ctx.ask(json!({"kind": "claim", "decision": row}))?;
            match field(outcome, "outcome")?.as_str() {
                Some("claimed") => {
                    return Ok(Pass::Claimed {
                        row: row.clone(),
                        disposition,
                    });
                }
                Some(result @ ("declined" | "uncertain")) => {
                    reuse = compose(
                        current.action,
                        &saved.action,
                        Some(APPROVAL_REUSE_CLAIM_FAILED),
                        false,
                    );
                    if result == "uncertain" {
                        // The claim may have committed: no retry, no launch.
                        reuse.action =
                            most_restrictive(reuse.action, GuardAction::RequireReapproval);
                    }
                }
                _ => return invalid(),
            }
        } else {
            pending = Some(row.clone());
        }
    }
    let mut decision = with_reuse(&current, &reuse, pending);
    decision.claim_disposition = claimed_disposition;
    finish(decision)
}
