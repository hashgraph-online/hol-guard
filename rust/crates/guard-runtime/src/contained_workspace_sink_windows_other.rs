//! Hands a list the box does not run to Guard's other Windows sink.
//!
//! The hook chose this runtime before anything planned the list, and a plan
//! depends on the shell's own `PATH`, so only the sink can tell. Nothing of
//! the list has started here. The other sink gets a snapshot of its own, with
//! a digest of its own, and authorizes and plans the call from the start.

use std::os::windows::process::CommandExt;
use std::process::Command;

use guard_runtime_windows_process::{ChildTree, ChildTreeOptions};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use super::call::{path_text, Arguments, Failure, Outcome};
use crate::codex_hook_bridge::contain::{discard, write_snapshot};

const CREATE_SUSPENDED: u32 = 0x4;
const NOT_STARTED: &str = "HOL Guard could not start this sandboxed command.";

/// Run `payload` in the sink `other` starts: that sink's exit code.
pub(super) fn run(
    arguments: &Arguments,
    payload: &Map<String, Value>,
    other: &[String],
) -> Outcome<i32> {
    let workspace = path_text(&arguments.workspace)?;
    let snapshot = serde_json::to_vec(&json!({
        "schema": crate::contained_test_request::SCHEMA,
        "workspace": workspace,
        "payload": payload,
    }))
    .map_err(|_| Failure::invalid(NOT_STARTED))?;
    let request = write_snapshot(&snapshot).ok_or_else(|| Failure::invalid(NOT_STARTED))?;
    let ended = path_text(&request)
        .ok()
        .and_then(|request| {
            let digest = hex::encode(Sha256::digest(&snapshot));
            let guard_home = path_text(&arguments.guard_home).ok()?;
            let home = path_text(&arguments.home).ok()?;
            let named = [
                ("--harness", arguments.harness.as_str()),
                ("--guard-home", guard_home.as_str()),
                ("--workspace", workspace.as_str()),
                ("--request-file", request.as_str()),
                ("--request-sha256", digest.as_str()),
                ("--home", home.as_str()),
            ];
            started(other, &named)
        })
        .ok_or_else(|| Failure::invalid(NOT_STARTED));
    // The other sink removes the request it claims; one it never read goes here.
    discard(&request);
    ended
}

/// The exit code of `other` with `named`, which ends when this process does.
fn started(other: &[String], named: &[(&str, &str)]) -> Option<i32> {
    let (program, leading) = other.split_first()?;
    let mut child = Command::new(program)
        .args(leading)
        .args(named.iter().flat_map(|(name, value)| [*name, *value]))
        .creation_flags(CREATE_SUSPENDED)
        .spawn()
        .ok()?;
    let held = ChildTree::adopt_suspended_with(
        &child,
        ChildTreeOptions {
            // A process it leaves running on purpose may outlive this one,
            // as it does when the harness starts that sink itself.
            allow_breakaway: true,
            ..ChildTreeOptions::default()
        },
    );
    if held.is_err() {
        let _ = child.kill();
    }
    let ended = child.wait().ok()?;
    held.ok().and(ended.code())
}
