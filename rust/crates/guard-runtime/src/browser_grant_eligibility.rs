//! BP-T061: which grants a filed browser intent may carry.
//!
//! Four tiers:
//! - `Routine`: the call's risk is its routine category, plus at most the
//!   informational external-domain flag. Every target may be offered, as
//!   before; the site targets also need a clean surface (below).
//! - `SharedSession`: the same, except the call also runs in a shared or
//!   remote-debugging profile (`browser_shared_profile`). Only `session-site`
//!   and, once the gate on the user's own browser is open, `site-verb` may be
//!   offered, and only with a clean surface.
//! - `Delegated`: the call hands a task to another agent (BPN-T041a) and carries no risk beyond
//!   that. Only `session-site` may be offered, and only with a clean surface. In a shared profile
//!   it has no tier, so it asks on every call.
//! - `Upload`: the call uploads files and carries no risk beyond that. Only `site-verb` may be
//!   offered, and only when Guard read every file and found ordinary workspace files
//!   (`browser_site_upload.rs`). In a shared profile it has no tier.
//!
//! A clean surface means the filed intent names no sensitive surface flag, no
//! password or payment element and no input that looks like a secret or a
//! payment detail. The hook fills `element` and `input` with the shape of
//! `BrowserActionV2` (`is_password`, `is_payment`, `preview_class`). A field
//! present in any other shape is read as unclean, never as absent.
//!
//! A download, a privileged step, sensitive-surface, Guard-origin and every other
//! hard-excluded risk fails every tier, because no tier allows a risk
//! beyond those named above.

use serde_json::{Map, Value};

use crate::browser_delegated_task::{
    uploads, DELEGATION_CATEGORY, PAGE_TOOL_CATEGORY, TRANSFER_CATEGORY,
};
use crate::browser_page_tool_mark::marked;
use crate::browser_site_grant::DURABLE_TARGET;
use crate::browser_site_upload::files_are_ordinary;
use crate::mcp_tool_policy_grants::risks_allow_grant;

/// The risk a shared or remote-debugging profile adds to a call.
pub(crate) const SHARED_PROFILE_RISK: &str = "browser_shared_profile";
/// The input preview classes no site grant covers.
const UNSAFE_PREVIEW_CLASSES: [&str; 2] = ["looks_like_secret", "looks_like_payment"];
/// The grant targets that predate site grants. They keep today's rule and
/// never see a surface check.
const LEGACY_TARGETS: [&str; 3] = ["exact", "category", "server"];

/// The targets a call in a shared or remote-debugging profile may be granted under. The durable
/// one counts only behind the gate (`browser_own_gate.rs`).
const SHARED_TARGETS: [&str; 2] = ["session-site", "site-verb"];

/// What every upload carries for being one. [`surface_clean`] still wants the files read and no
/// sensitive surface but the upload itself.
pub(crate) const UPLOAD_RISKS: [&str; 2] = ["browser_sensitive_surface", "filesystem_access"];
/// The surface flag of an upload.
const UPLOAD_SURFACE: &str = "upload";
/// What a call to a tool of the page carries for being one. Some drivers name the operation
/// "execute", and that word alone reads as a command. The mark is filed only for the operations
/// Guard knows, which run code of the page and never a command of this computer.
pub(crate) const PAGE_TOOL_RISKS: [&str; 3] = [
    "browser_sensitive_surface",
    "command_execution",
    DELEGATION_CATEGORY,
];
/// The surface flag of a step that runs code of the page.
const SCRIPT_SURFACE: &str = "script_eval";

/// How far a filed intent may be granted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GrantTier {
    Routine,
    SharedSession,
    Delegated,
    Upload,
    PageTool,
}

impl GrantTier {
    /// Whether a grant of `target` may be offered for, or cover, a call of
    /// this tier whose surface is `surface_clean`.
    pub(crate) fn allows(self, target: &str, surface_clean: bool) -> bool {
        match self {
            Self::Routine => LEGACY_TARGETS.contains(&target) || surface_clean,
            Self::SharedSession => SHARED_TARGETS.contains(&target) && surface_clean,
            Self::Delegated => target == "session-site" && surface_clean,
            Self::Upload | Self::PageTool => target == DURABLE_TARGET && surface_clean,
        }
    }
}

/// The tier of a call whose grant category is `category`
/// ([`crate::browser_delegated_task::intent_category`]) and whose
/// projected risks are `risks`, or none when no grant may cover it.
pub(crate) fn grant_tier<S: AsRef<str>>(category: &str, risks: &[S]) -> Option<GrantTier> {
    if category == DELEGATION_CATEGORY {
        return risks_allow_grant(category, risks).then_some(GrantTier::Delegated);
    }
    if category == TRANSFER_CATEGORY {
        let rest: Vec<&str> = risks
            .iter()
            .map(AsRef::as_ref)
            .filter(|risk| !UPLOAD_RISKS.contains(risk))
            .collect();
        return risks_allow_grant(category, &rest).then_some(GrantTier::Upload);
    }
    if category == PAGE_TOOL_CATEGORY {
        let runs = risks
            .iter()
            .any(|risk| risk.as_ref() == DELEGATION_CATEGORY);
        let rest = risks
            .iter()
            .map(AsRef::as_ref)
            .filter(|risk| !PAGE_TOOL_RISKS.contains(risk));
        let named: Vec<&str> = std::iter::once(PAGE_TOOL_CATEGORY).chain(rest).collect();
        return (runs && risks_allow_grant(category, &named)).then_some(GrantTier::PageTool);
    }
    if risks_allow_grant(category, risks) {
        return Some(GrantTier::Routine);
    }
    let shared = risks
        .iter()
        .any(|risk| risk.as_ref() == SHARED_PROFILE_RISK);
    let rest: Vec<&str> = risks
        .iter()
        .map(AsRef::as_ref)
        .filter(|risk| *risk != SHARED_PROFILE_RISK)
        .collect();
    (shared && risks_allow_grant(category, &rest)).then_some(GrantTier::SharedSession)
}

/// Whether the filed intent names no sensitive surface, no password or
/// payment element, no secret- or payment-looking input, no secret it moves and no file Guard could not clear.
pub(crate) fn surface_clean(intent: &Map<String, Value>) -> bool {
    let flags_clean = match intent.get("sensitive_surface_flags") {
        None | Some(Value::Null) => true,
        Some(Value::Array(flags)) => {
            let only = |surface: &str| flags.iter().all(|flag| flag == surface);
            flags.is_empty()
                || (uploads(intent) && only(UPLOAD_SURFACE))
                || (marked(intent).is_some() && only(SCRIPT_SURFACE))
        }
        Some(_) => false,
    };
    let element_clean = match intent.get("element") {
        None | Some(Value::Null) => true,
        Some(Value::Object(element)) => ["is_password", "is_payment"]
            .iter()
            .all(|key| matches!(element.get(*key), None | Some(Value::Bool(false)))),
        Some(_) => false,
    };
    let input_clean = match intent.get("input") {
        None | Some(Value::Null) => true,
        Some(Value::Object(input)) => match input.get("preview_class") {
            None | Some(Value::Null) => true,
            Some(Value::String(class)) => !UNSAFE_PREVIEW_CLASSES.contains(&class.as_str()),
            Some(_) => false,
        },
        Some(_) => false,
    };
    // Typing a secret always has its own card (PRD B4).
    let moves_no_secret = matches!(intent.get("secret_kind"), None | Some(Value::Null));
    // An upload whose files Guard did not read is never clean.
    let files_clean = !uploads(intent) || files_are_ordinary(intent);
    flags_clean && element_clean && input_clean && moves_no_secret && files_clean
}

#[cfg(test)]
#[path = "browser_grant_eligibility_tests.rs"]
mod tests;
