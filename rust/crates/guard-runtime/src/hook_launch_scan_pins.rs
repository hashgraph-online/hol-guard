//! The runtime-pin half of the hook launch scan: whether a Guard-owned
//! artifact still launches a durable runtime copy other than the current one.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

use super::{is_word, read_prefix};

const RETAINED_GENERATIONS: &str = "retained_bridge_generations";

/// Whether one artifact still launches a runtime copy other than `digest`.
pub(super) fn names_stale_runtime(path: &Path, digest: &str, limit: u64) -> bool {
    let Some(bytes) = read_prefix(path, limit) else {
        return false;
    };
    let text = String::from_utf8_lossy(&bytes);
    runtime_pins(&without_retained_generations(&text))
        .iter()
        .any(|pin| *pin != digest)
}

/// A Codex managed-hook manifest keeps its predecessors' bridge commands in
/// `retained_bridge_generations` so a hook already in flight across an update
/// still verifies. Those are history, not launchers: reading them as pins
/// marked every updated Codex install stale, and a reinstall only appends
/// another generation, so repair could never clear it.
fn without_retained_generations(text: &str) -> Cow<'_, str> {
    let Ok(Value::Object(mut manifest)) = serde_json::from_str::<Value>(text) else {
        return Cow::Borrowed(text);
    };
    if manifest.remove(RETAINED_GENERATIONS).is_none() {
        return Cow::Borrowed(text);
    }
    serde_json::to_string(&manifest).map_or(Cow::Borrowed(text), Cow::Owned)
}

/// Every digest a hook command pins: a frozen build launches its runtime from
/// the content-addressed durable copy `native-runtime/<sha256>/hol-guard-runtime[.exe]`,
/// and JSON configs may escape the separator. Requiring the executable name
/// keeps a preserved user field that only names the directory from counting.
pub(super) fn runtime_pins(text: &str) -> BTreeSet<&str> {
    static PIN: OnceLock<Regex> = OnceLock::new();
    let pin = PIN.get_or_init(|| {
        Regex::new(r"native-runtime[/\\]+([0-9a-f]{64})[/\\]+hol-guard-runtime(?:\.exe)?")
            .expect("runtime pin pattern")
    });
    let mut pins = BTreeSet::new();
    let mut at = 0;
    while let Some(found) = pin.captures_at(text, at) {
        let (Some(whole), Some(digest)) = (found.get(0), found.get(1)) else {
            break;
        };
        let next = text[whole.end()..].chars().next();
        if !next.is_some_and(|c| is_word(c) || matches!(c, '.' | '-')) {
            pins.insert(digest.as_str());
        }
        // The match starts with an ASCII letter, so this is a char boundary.
        at = whole.start() + 1;
    }
    pins
}
