//! The browser ask limit setting (BPN-T069).

use super::{coerce, ManagedInput, ManagedPolicySource};
use serde_json::{Map, Value};
use std::path::Path;

/// How many different browser approvals one session may ask for in ten minutes before Guard pauses
/// it (BPN-T069).
pub(crate) const BROWSER_ASK_CAP: &str = "browser_ask_cap";
const BROWSER_ASK_CAP_DEFAULT: i64 = 5;
pub(crate) const BROWSER_ASK_CAP_MAX: i64 = 100;

/// The configured cap: the managed value, else the person's own. A project file cannot set it,
/// because the agent the cap holds back can write that file.
pub(super) fn setting(managed: Option<&ManagedInput>, home: &Map<String, Value>) -> Option<i64> {
    let read = |value| coerce::optional_bounded_positive_int(value, BROWSER_ASK_CAP_MAX);
    managed
        .and_then(|policy| read(policy.settings.get(BROWSER_ASK_CAP)))
        .or_else(|| read(home.get(BROWSER_ASK_CAP)))
}

/// The effective cap. Settings that cannot be read give the default.
pub(crate) fn browser_ask_cap(guard_home: &Path) -> usize {
    browser_ask_cap_under(guard_home, &ManagedPolicySource::native())
}

/// [`browser_ask_cap`] under the managed policy `source` reads.
pub(super) fn browser_ask_cap_under(guard_home: &Path, source: &ManagedPolicySource) -> usize {
    super::effective_config(guard_home, None, source)
        .ok()
        .and_then(|config| config.get(BROWSER_ASK_CAP).and_then(Value::as_i64))
        .and_then(|cap| usize::try_from(cap).ok())
        .unwrap_or(BROWSER_ASK_CAP_DEFAULT as usize)
}
