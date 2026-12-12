//! Shared receipt identity checks for Codex launch trust and live state.

use std::path::Path;

use serde_json::{Map, Value};

use crate::codex_hook_bridge_trust_files::canonical;

pub(crate) const LEGACY_PROBE_FILE: &str = "runtime_transition_hook_probe.py";
const LEGACY_RECEIPT_FILE: &str = "native_decision_receipt.py";

/// A receipt that records exactly the bridge's identity needs no second file
/// check. Every field other than the role must match before reusing that check.
pub(crate) fn receipt_reuses_bridge(
    receipt: &Map<String, Value>,
    bridge: &Map<String, Value>,
) -> bool {
    receipt.len() == bridge.len()
        && receipt
            .iter()
            .all(|(field, value)| field == "role" || bridge.get(field) == Some(value))
}

/// New manifests bind the receipt to the bridge. Older source manifests
/// named sidecar files, and older frozen manifests bound both roles to the
/// executable. The legacy probe must still satisfy its original path checks.
pub(crate) fn observation_paths_match(
    bridge: &Path,
    runtime_path: &Path,
    receipt: Option<&Path>,
    probe: Option<&Path>,
) -> bool {
    let Some(receipt) = receipt else {
        return probe.is_none();
    };
    if receipt == bridge {
        return probe.is_none() || (runtime_path == bridge && probe == Some(bridge));
    }
    runtime_path != bridge
        && receipt == canonical(&runtime_path.with_file_name(LEGACY_RECEIPT_FILE))
        && probe.is_none_or(|path| {
            path == receipt.with_file_name(LEGACY_PROBE_FILE)
                && path == canonical(&runtime_path.with_file_name(LEGACY_PROBE_FILE))
        })
}
