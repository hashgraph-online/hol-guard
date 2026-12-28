//! What one caller's policy passes over a single subject may share.
//!
//! A caller that answers each need and replays `evaluate_pass` for the same
//! subject (`mcp_relay_decide_policy.rs`) would otherwise rerun the subject's
//! native recommendation and its device extension decision every round,
//! though neither reads an observation. The memo keeps both for the subject
//! it was made for, for that one call: a pass over any other subject, such as
//! a revalidation's refreshed one, evaluates afresh. Only a decided answer is
//! kept; a failed evaluation is repeated, and a memo whose lock cannot be
//! taken evaluates afresh.

use std::cell::Cell;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use guard_contracts::{McpExtensionInputV1, McpToolPolicySubjectV1};
use serde_json::Value;

use super::team_steer::Team;
use super::{evaluate_current, Flow};
use crate::browser_fill::Fill;
use crate::guard_config_load::browser_team_policy;
use crate::mcp_tool_policy_decision::Current;
use crate::mcp_tool_policy_extension::extension_decision_with_catalog;
use crate::provider_noise_session::NoiseCall;

/// The memo of one call's passes over `subject`.
pub(crate) struct PassMemo<'s> {
    subject: &'s McpToolPolicySubjectV1,
    current: OnceLock<Current>,
    /// `extension_decision` answers, by the action each refined.
    extension: Mutex<Vec<(String, Value)>>,
    catalog: Option<&'s crate::contributed_mcp_decision_op::Catalog<'s>>,
    /// The subject's provider noise session, read once for the call (`provider_noise_session.rs`).
    noise: Option<NoiseCall>,
    /// How the call stands when it types saved secrets (`browser_fill.rs`).
    fill: Option<&'s Fill>,
    /// The home's team policy, read for the call's first pass over a browser call.
    team: OnceLock<Option<Team>>,
    /// Guard's protocol relay covers the browser this call drives.
    relayed: bool,
    /// Why the call may not send its text where it goes (`browser_leak_relay.rs`).
    leaving: Option<String>,
    clean: Cell<bool>,
}

impl<'s> PassMemo<'s> {
    pub(crate) fn new(subject: &'s McpToolPolicySubjectV1) -> Self {
        Self {
            subject,
            current: OnceLock::new(),
            extension: Mutex::new(Vec::new()),
            catalog: None,
            noise: NoiseCall::open(subject.noise_session.as_deref()),
            fill: None,
            team: OnceLock::new(),
            relayed: false,
            leaving: None,
            clean: Cell::new(false),
        }
    }

    /// Whether Guard's protocol relay covers the browser this call drives.
    pub(crate) fn with_relayed(mut self, relayed: bool) -> Self {
        self.relayed = relayed;
        self
    }

    /// The call is an ordinary step in a clean session (`mcp_tool_policy_clean.rs`).
    pub(crate) fn with_clean(mut self, clean: bool) -> Self {
        self.clean = Cell::new(clean);
        self
    }

    /// The session read something private while the call was decided.
    pub(crate) fn end_clean(&self) {
        self.clean.set(false);
    }

    pub(crate) fn clean_for(&self, subject: &McpToolPolicySubjectV1) -> bool {
        self.clean.get() && self.covers(subject)
    }

    pub(crate) fn with_leaving(mut self, leaving: Option<String>) -> Self {
        self.leaving = leaving;
        self
    }

    /// Why `subject` may not send its text where it goes.
    pub(crate) fn leaving_for(&self, subject: &McpToolPolicySubjectV1) -> Option<&str> {
        self.leaving.as_deref().filter(|_| self.covers(subject))
    }

    /// The memo with `team` in place of the home's own policy.
    #[cfg(test)]
    pub(crate) fn with_team(self, team: Team) -> Self {
        let _ = self.team.set(Some(team));
        self
    }

    /// The team policy of the catalog's home. It belongs to the home, not to one subject.
    pub(crate) fn team(&self) -> Option<&Team> {
        self.team
            .get_or_init(|| {
                let home = self.catalog.map(|catalog| catalog.guard_home)?;
                (!home.is_empty()).then(|| Team {
                    policy: browser_team_policy(Path::new(home)),
                    relayed: self.relayed,
                })
            })
            .as_ref()
    }

    /// Drops what an earlier pass kept in the call's noise session. The caller calls it before
    /// each pass, so what the call writes follows its last pass alone.
    pub(crate) fn reset_noise(&self) {
        if let Some(noise) = &self.noise {
            noise.reset();
        }
    }

    /// The call's noise session with what its last pass kept, for the caller to write once the
    /// call is answered with a review (`NoiseCall::commit`).
    pub(crate) fn into_noise(self) -> Option<NoiseCall> {
        self.noise
    }

    pub(crate) fn with_catalog(
        subject: &'s McpToolPolicySubjectV1,
        catalog: &'s crate::contributed_mcp_decision_op::Catalog<'s>,
    ) -> Self {
        let mut memo = Self::new(subject);
        memo.catalog = Some(catalog);
        memo
    }

    pub(crate) fn with_fill(mut self, fill: Option<&'s Fill>) -> Self {
        self.fill = fill;
        self
    }

    /// How `subject` stands when it types saved secrets.
    pub(crate) fn fill_for(&self, subject: &McpToolPolicySubjectV1) -> Option<&Fill> {
        self.fill.filter(|_| self.covers(subject))
    }

    /// The noise session of a memo made for `subject` itself. A pass over another subject, such
    /// as a revalidation's refreshed one, has none and starts from zero.
    pub(crate) fn noise_for(&self, subject: &McpToolPolicySubjectV1) -> Option<&NoiseCall> {
        self.noise.as_ref().filter(|_| self.covers(subject))
    }

    /// Whether this memo was made for `subject` itself. An equal copy does
    /// not count: the borrow keeps the address from being reused meanwhile.
    fn covers(&self, subject: &McpToolPolicySubjectV1) -> bool {
        std::ptr::eq(self.subject, subject)
    }
}

/// `evaluate_current(subject, page)`, evaluated once per memo that covers it. A memo serves one
/// call, so the page is the same for every pass that uses it.
pub(super) fn current(
    memo: Option<&PassMemo<'_>>,
    subject: &McpToolPolicySubjectV1,
    page: Option<&str>,
) -> Flow<Current> {
    let Some(memo) = memo.filter(|memo| memo.covers(subject)) else {
        return evaluate_current(subject, page);
    };
    if let Some(current) = memo.current.get() {
        return Ok(current.clone());
    }
    let current = evaluate_current(subject, page)?;
    Ok(memo.current.get_or_init(|| current).clone())
}

/// `extension_decision(extension, action)` for `subject`'s own extension,
/// read from the store once per memo that covers it.
pub(super) fn extension(
    memo: Option<&PassMemo<'_>>,
    subject: &McpToolPolicySubjectV1,
    extension: &McpExtensionInputV1,
    action: &str,
    catalog: Option<&crate::contributed_mcp_decision_op::Catalog<'_>>,
) -> Value {
    let own = subject
        .extension
        .as_ref()
        .is_some_and(|own| std::ptr::eq(own, extension));
    let Some(memo) = memo.filter(|memo| {
        own && memo.covers(subject)
            && match (memo.catalog, catalog) {
                (None, None) => true,
                (Some(left), Some(right)) => std::ptr::eq(left, right),
                _ => false,
            }
    }) else {
        return extension_decision_with_catalog(extension, action, catalog);
    };
    if let Ok(answers) = memo.extension.lock() {
        if let Some((_, answer)) = answers.iter().find(|(seen, _)| seen == action) {
            return answer.clone();
        }
    }
    let answer = extension_decision_with_catalog(extension, action, catalog);
    if let Ok(mut answers) = memo.extension.lock() {
        answers.push((action.to_owned(), answer.clone()));
    }
    answer
}

#[cfg(test)]
#[path = "mcp_tool_policy_memo_tests.rs"]
mod tests;
