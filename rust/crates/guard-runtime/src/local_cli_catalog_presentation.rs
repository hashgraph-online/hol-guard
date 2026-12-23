//! Complete local CLI catalog presentation (root, distinct discoveries and other).

use std::collections::BTreeSet;

use guard_contracts::PackageScriptCommandV1;

use crate::daemon_lifecycle_text::py_strip;
use crate::local_cli_help::is_option_name;
use crate::local_mcp_grant_identity::is_command_id;

pub(crate) const FEATURE: &str = "local-cli-discover-catalog-presentation-v1";
const ROOT: &str = "root";
const OTHER: &str = "other";
const MAX_COMMANDS: usize = 101;

pub(crate) fn merge(
    tool_name: &str,
    discovered: &[PackageScriptCommandV1],
) -> Vec<PackageScriptCommandV1> {
    let stripped = py_strip(tool_name);
    let label = if stripped.is_empty() {
        "tool"
    } else {
        stripped
    };
    // Python tests the whole discovery list before filtering or truncating.
    let has_options = discovered
        .iter()
        .any(|command| is_option_name(&command.command_id));
    let root_description = if has_options {
        format!("Run {label} with no subcommand or option.")
    } else {
        format!("Run {label} without a subcommand.")
    };
    let mut merged = vec![entry(ROOT, label, label.to_owned(), root_description)];
    let mut seen: BTreeSet<&str> = [ROOT, OTHER].into();
    for command in discovered {
        if !is_command_id(&command.command_id) || !seen.insert(command.command_id.as_str()) {
            continue;
        }
        merged.push(command.clone());
        if merged.len() >= MAX_COMMANDS - 1 {
            break;
        }
    }
    merged.push(entry(
        OTHER,
        "Other commands",
        format!("{label} …"),
        "Any other command from this file that --help did not list.".to_owned(),
    ));
    merged
}

fn entry(
    command_id: &str,
    name: &str,
    usage: String,
    description: String,
) -> PackageScriptCommandV1 {
    PackageScriptCommandV1 {
        command_id: command_id.to_owned(),
        name: name.to_owned(),
        usage,
        description,
        parent_id: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn replays_python_catalog_presentation_vectors() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../../tests/fixtures/guard-local-cli-catalog-presentation.v1.json"
        ))
        .unwrap();
        assert_eq!(fixture["schema"], "guard-local-cli-catalog-presentation.v1");
        for case in fixture["cases"].as_array().unwrap() {
            let label = case["tool_name"].as_str().unwrap();
            let discovered: Vec<PackageScriptCommandV1> =
                serde_json::from_value(case["discovered"].clone()).unwrap();
            let expected: Vec<PackageScriptCommandV1> =
                serde_json::from_value(case["expected"].clone()).unwrap();
            assert_eq!(merge(label, &discovered), expected, "{}", case["name"]);
        }
    }
}
