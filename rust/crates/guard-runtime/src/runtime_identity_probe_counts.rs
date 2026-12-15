use std::collections::BTreeMap;

use serde_json::{json, Value};

/// Tally only what the probe saw. An unknown state isn't running or exited;
/// a running process whose build cannot be hashed is counted separately.
pub(super) fn instance_counts(instances: &[Value], artifacts: &BTreeMap<String, Value>) -> Value {
    let (mut running, mut exited, mut unidentified) = (0_usize, 0_usize, 0_usize);
    for row in instances {
        match row["state"].as_str() {
            Some("running") => {
                running += 1;
                let identified = row["artifact_id"]
                    .as_str()
                    .and_then(|id| artifacts.get(id))
                    .is_some_and(|artifact| !artifact["executable_sha256"].is_null());
                unidentified += usize::from(!identified);
            }
            Some("exited") => exited += 1,
            _ => {}
        }
    }
    json!({"running": running, "exited": exited, "unidentified": unidentified})
}

#[cfg(test)]
#[path = "runtime_identity_probe_counts_tests.rs"]
mod tests;
