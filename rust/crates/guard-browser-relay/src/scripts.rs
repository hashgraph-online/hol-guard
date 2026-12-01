//! The script inventory of each page the relay tracks (BP-T086, PRD 6.3 `page.script_hashes`).
//!
//! The browser reports each script it compiles with `Debugger.scriptParsed`, whose `hash` is the
//! SHA-256 of the script's source. The relay reads those events, which it forwards untouched, and
//! keeps the set of hashes for the document in each target's main frame. It never sends a command
//! of its own, so a page has an inventory only while the driver has the `Debugger` domain on.
//!
//! The inventory is a fact for providers that answer `browser.script-integrity`. Guard's own rules
//! do not read it. It holds digests only, never script text or URLs:
//!
//! - Only a 64-digit hexadecimal hash is kept, lowercased. Anything else is not a SHA-256 value and
//!   makes the inventory incomplete.
//! - A script from a subframe belongs to another document and is skipped. A script whose execution
//!   context the tracker does not know might be the main frame's, so it makes the inventory
//!   incomplete.
//! - At most [`SCRIPT_HASHES_PER_TARGET`] hashes are kept. Past that the inventory is incomplete.
//! - A committed main-frame navigation starts a new, empty inventory.

use std::collections::BTreeSet;
use std::sync::Arc;

use serde_json::Value;

use crate::caps::SCRIPT_HASHES_PER_TARGET;

/// The scripts of one document: the distinct SHA-256 hashes the browser reported for it, and
/// whether every script the relay saw is in the set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PageScripts {
    pub hashes: BTreeSet<String>,
    /// `false` when a script was dropped: past the cap, with an unreadable hash, or from an
    /// execution context the tracker could not place.
    pub complete: bool,
}

impl Default for PageScripts {
    fn default() -> Self {
        Self {
            hashes: BTreeSet::new(),
            complete: true,
        }
    }
}

/// Where a reported script runs, as far as the tracker can tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ScriptPlace {
    MainFrame,
    Subframe,
    Unknown,
}

/// Records one `Debugger.scriptParsed` event in `scripts`. The set is shared with facts already
/// handed out, so it is copied only when it changes.
pub(crate) fn note_script(scripts: &mut Arc<PageScripts>, params: &Value, place: ScriptPlace) {
    match place {
        ScriptPlace::Subframe => return,
        ScriptPlace::Unknown => {
            if scripts.complete {
                Arc::make_mut(scripts).complete = false;
            }
            return;
        }
        ScriptPlace::MainFrame => {}
    }
    let Some(hash) = params.get("hash").and_then(Value::as_str).and_then(sha256) else {
        if scripts.complete {
            Arc::make_mut(scripts).complete = false;
        }
        return;
    };
    if scripts.hashes.contains(&hash) {
        return;
    }
    let inventory = Arc::make_mut(scripts);
    if inventory.hashes.len() >= SCRIPT_HASHES_PER_TARGET {
        inventory.complete = false;
    } else {
        inventory.hashes.insert(hash);
    }
}

/// `hash` lowercased when it is a SHA-256 value written as 64 hexadecimal digits.
fn sha256(hash: &str) -> Option<String> {
    (hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| hash.to_ascii_lowercase())
}
