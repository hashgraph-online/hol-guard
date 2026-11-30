use super::*;
use crate::native_command_controls::CompiledNativeCommandControls;
use crate::pretool::evaluate_pre_tool_envelope_with_extensions;
use guard_contracts::{
    NativeCommandControlBindingV1, NativeExtensionControlLayerV1, NativeExtensionControlV1,
    NATIVE_COMMAND_CONTROL_BINDING_SCHEMA,
};

fn model(command: &str) -> CanonicalCommandV1 {
    crate::parse_command(&serde_json::from_value(serde_json::json!({"command": command})).unwrap())
        .unwrap()
}

fn binding(controls: &[(&str, &str, &str)], managed: bool) -> NativeCommandControlBindingV1 {
    let program = crate::native_command_program::authored_test_support::full_program();
    let mut binding = NativeCommandControlBindingV1 {
        active_security_digest: None,
        schema: NATIVE_COMMAND_CONTROL_BINDING_SCHEMA.into(),
        authority: None,
        program_digest: program.program_digest.clone(),
        catalog_digest: program.catalog_digest.clone(),
        trust_digest: program.trust_digest.clone(),
        health: "protected".into(),
        revision: 1,
        managed_revision: 2,
        effective_digest: String::new(),
        layers: vec![NativeExtensionControlLayerV1 {
            schema_version: "1.0.0".into(),
            kind: if managed {
                "signed-cloud"
            } else {
                "local-admin"
            }
            .into(),
            catalog_digest: program.catalog_digest.clone(),
            global_lockdown: false,
            controls: controls
                .iter()
                .map(|(kind, id, state)| NativeExtensionControlV1 {
                    target_kind: (*kind).into(),
                    target_id: (*id).into(),
                    state: (*state).into(),
                })
                .collect(),
        }],
    };
    binding.effective_digest = binding.compute_effective_digest().unwrap();
    binding
}

fn decision(
    command: &str,
    binding: &NativeCommandControlBindingV1,
) -> guard_contracts::PreToolResultV1 {
    let controls = authored_controls(binding).unwrap();
    evaluate_pre_tool_envelope_with_extensions(
        "claude-code",
        "PreToolUse",
        &serde_json::json!({
            "tool_name": "Bash", "tool_input": { "command": command }
        }),
        Some(&controls),
        None,
    )
}

fn authored_controls(
    binding: &NativeCommandControlBindingV1,
) -> Result<CompiledNativeCommandControls, &'static str> {
    CompiledNativeCommandControls::for_program(
        binding,
        crate::native_command_program::authored_test_support::full_program(),
    )
}

#[test]
fn the_embedded_artifact_compiles_to_the_fully_admitted_program() {
    let bytes = packaged_command_program_bytes();
    let embedded = NativeCommandProgram::from_embedded_artifact(bytes).unwrap();
    let admitted = NativeCommandProgram::from_packaged_bytes(bytes).unwrap();
    assert_eq!(format!("{embedded:?}"), format!("{admitted:?}"));
    // A blob that fails its build-time hash decodes to no bytes and stays closed.
    assert_eq!(
        NativeCommandProgram::from_embedded_artifact(&[]).unwrap_err(),
        "native_command_program_json_invalid"
    );
}

#[test]
fn packaged_program_is_admitted_once_and_exposes_explicit_coverage() {
    let first = packaged_command_program().unwrap();
    assert!(Arc::ptr_eq(&first, &packaged_command_program().unwrap()));
    let catalog: serde_json::Value =
        serde_json::from_slice(guard_command_catalog_data::CATALOG_JSON).unwrap();
    let entries = catalog["catalog"].as_array().unwrap();
    let mut catalog_ids: Vec<&str> = entries
        .iter()
        .map(|entry| entry["extension_id"].as_str().unwrap())
        .collect();
    catalog_ids.sort_unstable();
    let mut program_ids: Vec<String> = first
        .extensions
        .iter()
        .map(|extension| extension.extension_id.clone())
        .collect();
    program_ids.sort();
    assert_eq!(program_ids, catalog_ids);
    let expected_rules: usize = entries
        .iter()
        .map(|entry| entry["rule_count"].as_u64().unwrap() as usize)
        .sum();
    assert_eq!(first.rules.len(), expected_rules);
    let expected_capability_rules: usize = entries
        .iter()
        .flat_map(|entry| entry["rules"].as_array().unwrap().iter())
        .filter(|rule| rule["matcher_kind"].as_str() == Some("native-capability.v1"))
        .count();
    assert_eq!(
        first
            .rules
            .iter()
            .filter(|rule| rule.matcher.is_none())
            .count(),
        expected_capability_rules
    );
    // Optional coverage belongs to the full-library fixture, not core packaging.
    assert!(
        crate::native_command_program::authored_test_support::full_program()
            .runtime_coverage()
            .iter()
            .any(|(id, supported)| *id == "command.ollama.push" && *supported)
    );
}

#[test]
fn complete_observations_match_independent_python_reference_models() {
    let program = crate::native_command_program::authored_test_support::full_program();
    let active = program
        .extensions
        .iter()
        .map(|extension| extension.extension_id.clone())
        .collect();
    let fixture: Value = serde_json::from_str(include_str!(
        "../tests/fixtures/native-command-observations-v1.json"
    ))
    .unwrap();
    assert_eq!(fixture["semantic_profile"], "cpython-3.12-ucd15");
    let mut mismatches = Vec::new();
    for case in fixture["cases"].as_array().unwrap() {
        let command: CanonicalCommandV1 = serde_json::from_value(case["model"].clone()).unwrap();
        let actual = program
            .observe_declarative(&command, &active, None)
            .unwrap();
        // This fixture independently covers Python declarative observations.
        // Compatibility attribution has a separate, explicit qualification set.
        let declarative: Vec<_> = actual
            .observations
            .iter()
            .filter(|observation| {
                program
                    .rules
                    .iter()
                    .any(|rule| rule.rule_id == observation.rule_id && rule.matcher.is_some())
            })
            .collect();
        let expected = serde_json::to_value(
            case["observations"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|observation| {
                    program.rules.iter().any(|rule| {
                        rule.rule_id == observation["rule_id"] && rule.matcher.is_some()
                    })
                })
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let value = serde_json::to_value(declarative).unwrap();
        if value != expected {
            mismatches.push(format!(
                "{}\nexpected={}\nactual={}",
                case["command"], expected, value
            ));
        }
    }
    assert!(
        mismatches.is_empty(),
        "{} differences; first:\n{}",
        mismatches.len(),
        mismatches
            .iter()
            .take(8)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn local_opt_in_selects_ollama_and_safe_evidence_stays_on_its_own_segment() {
    let enabled = binding(&[("extension", "command.ollama", "enabled")], false);
    let plain = decision("ollama push model", &enabled);
    assert!(matches!(plain.minimum_action.as_str(), "review" | "block"));
    let evidence = plain.command_extensions.unwrap();
    let push = evidence
        .observations
        .iter()
        .find(|item| item.rule_id == "command.ollama.push")
        .unwrap();
    assert_eq!(push.effective_segment_indexes, [0]);
    assert!(push.uncertainty_reasons.is_empty());
    let mixed = decision("ollama push first --help && ollama rm second", &enabled)
        .command_extensions
        .unwrap();
    assert!(mixed
        .observations
        .iter()
        .find(|item| item.rule_id == "command.ollama.push")
        .unwrap()
        .effective_segment_indexes
        .is_empty());
    assert_eq!(
        mixed
            .observations
            .iter()
            .find(|item| item.rule_id == "command.ollama.rm")
            .unwrap()
            .effective_segment_indexes,
        [1]
    );
    for inactive in [
        binding(&[], false),
        binding(&[("extension", "command.ollama", "enabled")], true),
        binding(&[("extension", "command.ollama", "disabled")], false),
    ] {
        assert!(decision("ollama push model", &inactive)
            .command_extensions
            .unwrap()
            .observations
            .iter()
            .all(|item| item.extension_id != "command.ollama"));
    }
}

#[test]
fn disabled_permission_and_failed_authority_cannot_become_allow() {
    let disabled = binding(
        &[
            ("extension", "command.ollama", "enabled"),
            ("permission", "command.ollama.permission.push", "disabled"),
        ],
        false,
    );
    assert_eq!(
        decision("ollama push model", &disabled).minimum_action,
        "block"
    );
    let mut unavailable = binding(&[], false);
    unavailable.health = "tampered".into();
    unavailable.effective_digest = unavailable.compute_effective_digest().unwrap();
    assert_eq!(decision("pwd", &unavailable).minimum_action, "block");
    let enabled = binding(
        &[(
            "permission",
            "command.filesystem.permission.recursive-remove",
            "enabled",
        )],
        false,
    );
    // Unknown targets are rejected during admission, never silently ignored.
    assert!(authored_controls(&enabled).is_err());
}

#[test]
fn a_previously_reviewable_command_becomes_a_hard_floor_after_permission_disable() {
    let enabled = binding(&[("extension", "command.ollama", "enabled")], false);
    let before = decision("ollama push model", &enabled);
    assert_eq!(before.minimum_action, "review");
    let mut disabled = binding(
        &[
            ("extension", "command.ollama", "enabled"),
            ("permission", "command.ollama.permission.push", "disabled"),
        ],
        false,
    );
    disabled.revision = enabled.revision + 1;
    disabled.effective_digest = disabled.compute_effective_digest().unwrap();
    let after = decision("ollama push model", &disabled);
    assert_eq!(after.minimum_action, "block");
    assert_eq!(after.policy_action, "block");
    assert_eq!(after.decision, "deny");
    let old = before.command_extensions.unwrap().binding;
    let current = after.command_extensions.unwrap().binding;
    assert_ne!(
        old.control_effective_digest,
        current.control_effective_digest
    );
    assert_eq!(current.control_revision, old.control_revision + 1);
    // The production worker only calls ordinary review approval reuse for a
    // review floor. Its persisted-row integration is qualified separately.
}

#[test]
fn controls_are_bound_to_program_and_both_independent_revisions() {
    let original = binding(&[("extension", "command.ollama", "enabled")], false);
    let first = decision("ollama push model", &original)
        .command_extensions
        .unwrap();
    let mut changed = original.clone();
    changed.managed_revision += 1;
    changed.effective_digest = changed.compute_effective_digest().unwrap();
    let second = decision("ollama push model", &changed)
        .command_extensions
        .unwrap();
    assert_ne!(
        first.binding.control_effective_digest,
        second.binding.control_effective_digest
    );
    assert_ne!(
        first.binding.managed_control_revision,
        second.binding.managed_control_revision
    );
    assert_eq!(
        first.binding.observations_digest,
        second.binding.observations_digest
    );
    changed.program_digest = "f".repeat(64);
    assert!(authored_controls(&changed).is_err());
    let controls = authored_controls(&original).unwrap();
    let result = controls.apply(
        &model("ollama push model"),
        decision("gh api graphql -f query='{ viewer { login } }'", &original),
        Some(Instant::now()),
    );
    // The deadline is already past, so the check observes nothing. That is a
    // transient failure, not a command the controls cannot match, so it
    // settles at a review the user can answer. The evidence field keeps one
    // value for both, because consumers pin it.
    assert_eq!(result.minimum_action, "review");
    let observations = result.command_extensions.unwrap();
    assert_eq!(
        observations.evaluation_error.as_deref(),
        Some("native_command_evaluation_failed")
    );
    assert_eq!(observations.binding.uncertainty_count, 1);
}

#[test]
fn admission_rejects_tampered_unknown_and_invalid_nodes() {
    let mut value: Value = serde_json::from_slice(packaged_command_program_bytes()).unwrap();
    value["semantic_profile"] = "unqualified-unicode".into();
    let bytes = serde_json::to_vec(&value).unwrap();
    assert_eq!(
        NativeCommandProgram::from_packaged_bytes(&bytes).unwrap_err(),
        "native_command_program_digest_mismatch"
    );
    value.as_object_mut().unwrap().remove("program_digest");
    value["program_digest"] = digest_value(PROGRAM_DOMAIN, &value).unwrap().into();
    assert_eq!(
        NativeCommandProgram::from_packaged_bytes(&serde_json::to_vec(&value).unwrap())
            .unwrap_err(),
        "native_command_program_version_unsupported"
    );
    let unknown = RawNode {
        op: "arbitrary-python-import.v1".into(),
        config: serde_json::json!({}),
        children: BTreeMap::new(),
    };
    assert_eq!(
        compile_node(unknown, &BTreeMap::new()).unwrap_err(),
        "native_command_operation_unknown"
    );
}

#[test]
fn graph_depth_proof_cannot_be_bypassed_by_memoized_shared_children() {
    let mut nodes = vec![Node {
        operation: "arguments.v1".into(),
        matcher: Matcher::Arguments(ArgumentsNode {
            executables: BTreeSet::new(),
            required_arguments: BTreeSet::new(),
        }),
    }];
    for index in 1..=MAX_DEPTH + 1 {
        nodes.push(Node {
            operation: "any.v1".into(),
            matcher: Matcher::Any(vec![index - 1]),
        });
    }
    let mut visit = vec![0; nodes.len()];
    let mut heights = vec![0; nodes.len()];
    for index in 0..=MAX_DEPTH {
        assert_eq!(
            validate_graph(index, &nodes, &mut visit, &mut heights, 0).unwrap(),
            index
        );
    }
    assert!(validate_graph(MAX_DEPTH + 1, &nodes, &mut visit, &mut heights, 0).is_err());
}

#[test]
fn compatibility_safe_commands_and_ruleless_permissions_obey_controls() {
    let unrestricted = binding(&[], false);
    // This wrapper has no verified repository context; extension consent
    // cannot prove that Git's effective configuration is execution-free.
    assert_eq!(
        decision("git status", &unrestricted).minimum_action,
        "require-reapproval"
    );
    for (kind, target, command) in [
        ("extension", "command.git", "git status"),
        ("permission", "command.git.permission.status", "git status"),
        ("permission", "command.git.permission.diff", "git diff"),
        ("extension", "command.github", "gh pr list"),
        (
            "permission",
            "command.github.permission.read-remote",
            "gh pr list",
        ),
        (
            "permission",
            "command.github.permission.read-remote",
            "gh auth status",
        ),
        (
            "permission",
            "command.github.permission.propose-remote",
            "gh pr create --title title --body body",
        ),
        (
            "permission",
            "command.github.permission.create-private-remote",
            "gh repo create todo-app --private --source=.",
        ),
    ] {
        let controlled = binding(&[(kind, target, "disabled")], false);
        assert_eq!(
            decision(command, &controlled).minimum_action,
            "block",
            "{command} {target}"
        );
    }
    let direct = decision("gh pr list", &unrestricted)
        .command_extensions
        .unwrap();
    assert!(direct
        .permission_observations
        .iter()
        .any(|item| item.permission_id == "command.github.permission.read-remote"));
    for command in ["git cat-file --batch-check", "docker compose ps"] {
        let result = decision(command, &unrestricted);
        assert_eq!(result.minimum_action, "review", "{command}");
        assert!(!result.explicitly_benign, "{command}");
        assert!(result.command_extensions.unwrap().binding.uncertainty_count > 0);
    }
}

#[path = "native_command_program_control_tests.rs"]
mod controls;

#[cfg(windows)]
#[path = "native_command_windows_runner_tests.rs"]
mod windows_runner;

#[test]
fn program_budget_matches_delivery_manifest() {
    let manifest: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../contracts/catalog-delivery/limits.json"
    ))
    .unwrap();
    assert_eq!(
        manifest["max_native_command_program_bytes"].as_u64(),
        Some(MAX_PROGRAM_BYTES as u64)
    );
}

#[test]
fn canonical_encoding_sorts_nested_objects_and_preserves_utf8() {
    let value: Value =
        serde_json::from_str(r#"{"z":{"β":2,"a":1},"a":["ü",{"b":2,"a":1}]}"#).unwrap();
    assert_eq!(
        canonical_json_bytes(&value).unwrap(),
        r#"{"a":["ü",{"a":1,"b":2}],"z":{"a":1,"β":2}}"#.as_bytes()
    );
}
