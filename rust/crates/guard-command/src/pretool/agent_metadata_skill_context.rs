//! The skill record Qoder sends beside a `Skill` call.

use serde_json::Value;

/// Qoder's record of the skill a `Skill` call resolved: its name, where it
/// was found and the plugin that ships it. Short labels only; it runs nothing.
pub(super) fn bounded_skill_context(context: &Value) -> bool {
    let label = |value: &Value| value.as_str().is_some_and(|text| text.len() <= 4096);
    context.as_object().is_some_and(|context| {
        context.iter().all(|(key, value)| match key.as_str() {
            "plugin" => value.as_object().is_some_and(|plugin| {
                plugin.iter().all(|(key, value)| {
                    matches!(
                        key.as_str(),
                        "displayName"
                            | "itemKind"
                            | "marketItemId"
                            | "marketSourceId"
                            | "orgId"
                            | "version"
                    ) && label(value)
                })
            }),
            "activation_source"
            | "requested_skill_name"
            | "skill_location"
            | "skill_name"
            | "skill_source"
            | "skill_type" => label(value),
            _ => false,
        })
    })
}
