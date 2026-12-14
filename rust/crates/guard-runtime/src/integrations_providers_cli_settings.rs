//! The settings change `hol-guard integrations settings` asks the daemon to preview: the provider's
//! current rows with the requested edits applied. The daemon checks every value again and refuses
//! a change made against settings that moved since they were read.

use serde_json::{json, Map, Value};

use super::args::SettingsChange;
use super::render::{rows, strings};
use crate::daemon_cli_reply::{failure, show, Failure};

const EFFECTS: [&str; 3] = ["observe", "tighten", "enforce"];

/// The row for `capability`, added with the default settings when the provider has none yet.
fn row<'a>(
    settings: &'a mut Vec<Map<String, Value>>,
    capability: &str,
) -> &'a mut Map<String, Value> {
    let at = settings
        .iter()
        .position(|row| row.get("capability").and_then(Value::as_str) == Some(capability));
    let index = at.unwrap_or_else(|| {
        let fresh = json!({
            "capability": capability,
            "effect": "tighten",
            "require_fresh_check": false,
            "quieted_reason_codes": [],
        });
        settings.push(fresh.as_object().cloned().unwrap_or_default());
        settings.len() - 1
    });
    &mut settings[index]
}

/// `{"settings": [...], "enabled_opt_in_facts": [...]}` for the provider whose current state is
/// `detail`.
pub(super) fn requested(
    detail: &Map<String, Value>,
    change: &SettingsChange,
) -> Result<Map<String, Value>, Failure> {
    let mut settings = rows(detail.get("settings"));
    if let Some(on) = change.enforce_blocks {
        let summary = detail.get("summary").and_then(Value::as_object);
        let mut capabilities = strings(summary.and_then(|summary| summary.get("capabilities")));
        capabilities.extend(settings.iter().map(|row| show(row.get("capability"))));
        let mut seen = Vec::new();
        for capability in capabilities {
            if seen.contains(&capability) {
                continue;
            }
            let row = row(&mut settings, &capability);
            if on {
                row.insert("effect".to_owned(), json!("enforce"));
            } else if row.get("effect").and_then(Value::as_str) == Some("enforce") {
                row.insert("effect".to_owned(), json!("tighten"));
            }
            seen.push(capability);
        }
    }
    for (capability, level) in &change.effects {
        let level = level.trim().to_lowercase();
        if !EFFECTS.contains(&level.as_str()) {
            let message = format!("{level} is not one of {}.", EFFECTS.join(", "));
            return Err(failure("invalid_request", &message));
        }
        row(&mut settings, capability.trim()).insert("effect".to_owned(), json!(level));
    }
    for (capability, flag) in &change.require_fresh {
        let on = match flag.trim().to_lowercase().as_str() {
            "on" => true,
            "off" => false,
            _ => {
                return Err(failure(
                    "invalid_request",
                    "--require-fresh takes on or off.",
                ))
            }
        };
        row(&mut settings, capability.trim()).insert("require_fresh_check".to_owned(), json!(on));
    }
    let facts = if change.no_opt_in {
        Vec::new()
    } else if let Some(shares) = &change.shares {
        shares.clone()
    } else {
        strings(detail.get("enabled_opt_in_facts"))
    };
    let mut request = Map::new();
    request.insert("settings".to_owned(), json!(settings));
    request.insert("enabled_opt_in_facts".to_owned(), json!(facts));
    Ok(request)
}
