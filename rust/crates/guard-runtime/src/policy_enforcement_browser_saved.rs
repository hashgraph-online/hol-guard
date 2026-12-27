//! BPN-T089: the user's saved blocks, read before a hook lets a browser call run with no card.
//!
//! The relay checks a saved "Block on this site" before it lets a routine call run. The hook's
//! saved-decision step reads only calls that still need a review, so a lifted call would never
//! meet that block. [`blocked_or_unknown`] looks first. It only ever keeps a review: a row counts
//! whether or not its signature verifies, and a store that cannot be read counts as a block.

use guard_command::browser_guard_origin::current_guard_home;
use rusqlite::params;
use serde_json::Value;

use crate::browser_site_deny::call_deny_selectors;
use crate::hook_direct::saved_decision::review_request::browser::{browser_intent, HookLaunch};
use crate::local_store_read::{open_read_only_cached, table_exists, STORE_FILE_NAME};

/// Stands for a missing tool name or site, and matches no row.
const NOTHING: &str = "\n";

/// A live row that is no allow and names the site, the tool, or everything the agent does. A row
/// for one exact call of the tool counts only when `?5` asks for it.
const BLOCK_SQL: &str = "select exists (select 1 from policy_decisions \
     where harness in (?1, '*') and action <> 'allow' \
       and (expires_at is null or julianday(expires_at) is null \
            or julianday(expires_at) > julianday('now')) \
       and (artifact_id in (?2, ?3) \
            or (instr(coalesce(artifact_id, ''), ?4) > 0 and (artifact_hash is null or ?5)) \
            or (artifact_id is null and scope in ('harness', 'global'))))";

/// Whether a saved block may cover the browser call in `payload`, or Guard cannot tell. `exact`
/// also counts a block saved for any single call of the same tool. A server behind Guard's own
/// relay is left to the relay, which refuses the call instead of asking.
pub(super) fn blocked_or_unknown(
    payload: &Value,
    harness: &str,
    event: &str,
    cwd: Option<&str>,
    home_dir: Option<&str>,
    exact: bool,
) -> bool {
    let Some(guard_home) = current_guard_home() else {
        return true;
    };
    if !exact && super::hook_launch_relayed(payload, harness, event, cwd, home_dir, &guard_home) {
        return false;
    }
    let connection = match open_read_only_cached(&guard_home.join(STORE_FILE_NAME)) {
        Ok(Some(connection)) => connection,
        Ok(None) => return false,
        Err(_) => return true,
    };
    match table_exists(&connection, "policy_decisions") {
        Ok(true) => {}
        Ok(false) => return false,
        Err(_) => return true,
    }
    let (Some(fields), Some(home)) = (payload.as_object(), guard_home.to_str()) else {
        return true;
    };
    let launch = HookLaunch {
        workspace: cwd,
        home_dir,
    };
    let intent = browser_intent(harness, fields, home, launch);
    let text = |key: &str| intent.as_ref()?.get(key)?.as_str();
    let mut places = vec![call_deny_selectors(
        text("target_origin"),
        text("target_url"),
    )];
    places.extend(
        super::opened::opened_pages(harness, payload)
            .iter()
            .map(|page| call_deny_selectors(None, Some(page))),
    );
    let tool = fields
        .get("tool_name")
        .and_then(Value::as_str)
        .filter(|tool| !tool.trim().is_empty())
        .unwrap_or(NOTHING);
    places.iter().any(|sites| {
        let site = |index: usize| sites.get(index).map_or(NOTHING, String::as_str);
        connection
            .query_row(
                BLOCK_SQL,
                params![harness, site(0), site(1), tool, exact],
                |row| row.get(0),
            )
            .unwrap_or(true)
    })
}

#[cfg(test)]
#[path = "policy_enforcement_browser_saved_tests.rs"]
mod tests;
