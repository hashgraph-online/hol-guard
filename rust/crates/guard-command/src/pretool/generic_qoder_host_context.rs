//! Host context Qoder adds to every hook payload.
//!
//! Qoder names the folders its window opened in `workspace_dirs`, and for a
//! `Skill` call it adds `skill_context`: the record of the skill it resolved
//! (its name, where it was installed from and the marketplace entry). Neither
//! names a command or a target the tool acts on. Each is checked for that
//! shape and removed, so the rest of the envelope still meets the host-context
//! allowlist every other harness is held to.

use serde_json::{Map, Value};

/// Keys Qoder writes in `skill_context`.
const SKILL_CONTEXT_KEYS: &[&str] = &[
    "activation_source",
    "plugin",
    "requested_skill_name",
    "skill_location",
    "skill_name",
    "skill_source",
    "skill_type",
];

/// Keys of the marketplace entry Qoder records as `skill_context.plugin`.
const PLUGIN_KEYS: &[&str] = &[
    "displayName",
    "itemKind",
    "marketItemId",
    "marketSourceId",
    "orgId",
    "version",
];

/// One text field Qoder records: short display or identifier text.
const MAX_FIELD_BYTES: usize = 4096;
/// Folders one Qoder window may name.
const MAX_WORKSPACE_DIRS: usize = 64;

/// Removes Qoder's host context from `envelope`. False when a field has a
/// shape Qoder does not send, which keeps the call reviewed.
pub(super) fn strip(envelope: &mut Map<String, Value>, tool_name: Option<&str>) -> bool {
    if let Some(dirs) = envelope.remove("workspace_dirs") {
        let Some(dirs) = dirs.as_array() else {
            return false;
        };
        if dirs.len() > MAX_WORKSPACE_DIRS || !dirs.iter().all(short_text) {
            return false;
        }
    }
    if let Some(context) = envelope.remove("skill_context") {
        if tool_name != Some("Skill") || !skill_context(&context) {
            return false;
        }
    }
    true
}

fn skill_context(context: &Value) -> bool {
    let Some(fields) = context.as_object() else {
        return false;
    };
    fields.iter().all(|(key, value)| {
        SKILL_CONTEXT_KEYS.contains(&key.as_str())
            && match key.as_str() {
                "plugin" => value.is_null() || plugin(value),
                _ => value.is_null() || short_text(value),
            }
    })
}

fn plugin(value: &Value) -> bool {
    value.as_object().is_some_and(|fields| {
        fields.iter().all(|(key, value)| {
            PLUGIN_KEYS.contains(&key.as_str()) && (value.is_null() || short_text(value))
        })
    })
}

fn short_text(value: &Value) -> bool {
    value
        .as_str()
        .is_some_and(|text| text.len() <= MAX_FIELD_BYTES && !text.contains('\0'))
}
