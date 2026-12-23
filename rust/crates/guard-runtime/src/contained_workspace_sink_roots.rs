//! Folders outside the workspace the box may read (GSB-T035).
//!
//! With contained entry on, the resident lists in its receipt each folder the
//! command names that an allow saved through the approval gate covers. The
//! sink takes only a folder both receipts list and that it admits again
//! itself, and the box profile checks each one once more. After a run that
//! failed, the sink asks the resident to queue one review per named folder
//! that no allow covers yet, so the user can allow it for the next run. The
//! ask is best effort: a resident that does not answer in time leaves the
//! run's own result unchanged.

use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use super::Arguments;
use crate::codex_hook_bridge_direct::STATE_DIRECTORY;
use crate::contained_root_grant::{admitted, candidates, granted_in};
use crate::local_store_read::STORE_FILE_NAME;
use crate::protect_guidance::terminal_safe;
use guard_command::local_supply_chain::Timestamp;

/// How long the sink waits for the resident to queue the reviews.
const PROPOSAL_BUDGET_MS: u64 = 500;
const SOURCE: &str = "contained-workspace-sink";

/// The folders both receipts grant, admitted again here, in the first
/// receipt's order. Nothing unless contained entry is on.
pub(super) fn granted(
    entry: bool,
    first: &Map<String, Value>,
    second: &Map<String, Value>,
    arguments: &Arguments,
    workspace: &Path,
) -> Vec<String> {
    if !entry {
        return Vec::new();
    }
    let later = granted_in(second);
    granted_in(first)
        .into_iter()
        .filter(|root| later.contains(root))
        .filter_map(|root| admitted(&root, workspace, &arguments.home, &arguments.guard_home))
        .collect()
}

/// Ask the resident to queue a review for each folder `command` names that
/// `granted` does not hold.
/// The folders it asked about, in the order the command named them: empty when it asked about none.
pub(super) fn propose(
    arguments: &Arguments,
    workspace: &Path,
    command: &str,
    granted: &[String],
) -> Vec<String> {
    let roots = unasked(arguments, workspace, command, granted);
    let Some(body) = request(arguments, workspace, command, granted) else {
        return Vec::new();
    };
    let state_base = arguments.guard_home.join(STATE_DIRECTORY);
    let deadline = Instant::now() + Duration::from_millis(PROPOSAL_BUDGET_MS);
    let _ = crate::codex_hook_bridge_direct_resident::send_to_live_resident(
        &state_base,
        &body,
        deadline,
    );
    roots
}

/// The folders `command` names that `granted` does not hold.
fn unasked(
    arguments: &Arguments,
    workspace: &Path,
    command: &str,
    granted: &[String],
) -> Vec<String> {
    candidates(command, workspace, &arguments.home, &arguments.guard_home)
        .into_iter()
        .filter(|root| !granted.contains(root))
        .collect()
}

/// How many folders the agent's sentence names; the review lists the rest.
const NAMED_FOLDERS: usize = 3;

/// The one sentence a failed run tells the agent about the folders Guard asked the user to
/// allow: it names the folder and the two choices the user has. A protected location is never
/// among `roots`, because `candidates` admits none. A folder's name is not Guard's text, so a
/// control or other unprintable character in it shows as `?`: it cannot restyle the terminal or
/// start a line of its own.
pub(super) fn sentence(roots: &[String]) -> Option<String> {
    let (first, rest) = roots.split_first()?;
    let mut named = vec![terminal_safe(first)];
    named.extend(
        rest.iter()
            .take(NAMED_FOLDERS - 1)
            .map(|root| terminal_safe(root)),
    );
    let more = roots.len().saturating_sub(NAMED_FOLDERS);
    let tail = if more > 0 {
        format!(" and {more} more")
    } else {
        String::new()
    };
    Some(format!(
        "Guard asked the user to let this sandbox read {}{tail}: the user can choose Allow once or Always allow, then run the command again.",
        named.join(", ")
    ))
}

/// The read roots a run's profile is given: the folders the user approved
/// first, then those their prompts named, without repeats and within the
/// budget both backends take. At most `contained_root_grant::MAX_ROOTS`
/// folders are approved, fewer than that budget, so a prompt-named folder
/// never pushes an approved one out.
pub(super) fn read_roots(approved: &[String], prompted: Vec<String>) -> Vec<String> {
    let mut roots: Vec<String> = Vec::new();
    for root in approved.iter().cloned().chain(prompted) {
        if roots.len() == guard_command::contained_prompt_reads::MAX_ROOTS {
            break;
        }
        if !roots.contains(&root) {
            roots.push(root);
        }
    }
    roots
}

/// The resident request that queues the reviews, or `None` when the command
/// names no folder left to propose.
pub(super) fn request(
    arguments: &Arguments,
    workspace: &Path,
    command: &str,
    granted: &[String],
) -> Option<Vec<u8>> {
    let roots = unasked(arguments, workspace, command, granted);
    if roots.is_empty() {
        return None;
    }
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).ok()?;
    let guard_home = arguments.guard_home.to_str()?;
    let store_path = Path::new(guard_home).join(STORE_FILE_NAME);
    serde_json::to_vec(&json!({
        "operation": "guard_store",
        "deadline_budget_ms": PROPOSAL_BUDGET_MS,
        "request": {
            "schema": guard_contracts::GUARD_STORE_REQUEST_SCHEMA,
            "request_id": hex::encode(id),
            "store_path": store_path.to_str()?,
            "guard_home": guard_home,
            "method": crate::guard_store_contained_root::METHOD,
            "source": SOURCE,
            "busy_timeout_ms": PROPOSAL_BUDGET_MS,
            "args": {
                "harness": arguments.harness,
                "workspace": workspace.to_str()?,
                "home": arguments.home.to_str()?,
                "roots": roots,
                "now": Timestamp::now_utc().isoformat(),
            },
        },
    }))
    .ok()
}

#[cfg(test)]
#[path = "contained_workspace_sink_roots_tests.rs"]
mod tests;
