use super::*;
use crate::native_command_controls::CompiledNativeCommandControls;
use crate::{parse_command, CommandModelRequestV1};
use guard_contracts::NativeCommandControlBindingV1;

const EXAMPLE: &[u8] = include_bytes!("../tests/fixtures/command-source-example.v1.json");
const TRUST: &[u8] = guard_command_catalog_data::TRUST_MAP_JSON;

#[path = "native_command_source_parity_tests.rs"]
mod parity;

fn compiled() -> CompiledSourceCatalog {
    compile_addition(&[EXAMPLE], TRUST).unwrap()
}

fn controls(
    output: &CompiledSourceCatalog,
    enabled: bool,
    blocked: bool,
) -> CompiledNativeCommandControls {
    let mut targets = Vec::new();
    if enabled {
        targets.push(serde_json::json!({"target_kind":"extension", "target_id":"command.example-cli", "state":"enabled"}));
    }
    if blocked {
        targets.push(serde_json::json!({"target_kind":"permission", "target_id":"command.example-cli.permission.destroy", "state":"disabled"}));
    }
    controls_with_targets(output, targets)
}

fn controls_with_targets(
    output: &CompiledSourceCatalog,
    targets: Vec<Value>,
) -> CompiledNativeCommandControls {
    let program = Arc::new(
        NativeCommandProgram::from_packaged_bytes(&serde_json::to_vec(&output.program).unwrap())
            .unwrap(),
    );
    let mut binding: NativeCommandControlBindingV1 = serde_json::from_value(serde_json::json!({
        "schema":"guard.native-command-control-binding.v1",
        "program_digest":program.program_digest,"catalog_digest":program.catalog_digest,"trust_digest":program.trust_digest,
        "health":"protected","revision":1,"managed_revision":0,"effective_digest":"",
        "layers":[{"schema_version":"1.0.0","kind":"local-admin","catalog_digest":program.catalog_digest,
                   "global_lockdown":false,"controls":targets}],
    })).unwrap();
    binding.effective_digest = binding.compute_effective_digest().unwrap();
    CompiledNativeCommandControls::for_program(&binding, program).unwrap()
}

#[test]
fn xrpl_muse_review_evidence_and_catalog_redact_private_inputs() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/command-source-xrpl-muse-skill.v1.json"
    ))
    .unwrap();
    let output =
        compile_fixture_build_request(&serde_json::to_vec(&fixture["build"]).unwrap()).unwrap();
    let catalog = serde_json::to_string(&output.catalog).unwrap();
    let private_path = "/tmp/xrpl-fixture-private-path";
    let private_env = "synthetic-xrpl-env-value";
    for (case_id, argument) in [
        ("batch-wrapper-permission-disabled", "12345"),
        (
            "allowlist-add-quoted-reordered-permission-disabled",
            "Treasury wallet",
        ),
    ] {
        let case = fixture["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["id"] == case_id)
            .unwrap();
        let permission = case["disabled_permissions"][0].as_str().unwrap();
        let rule_id = case["rule_id"].as_str().unwrap();
        let fixture_command = case["command"].as_str().unwrap();
        let command = fixture_command
            .strip_prefix("env LC_ALL=C ")
            .unwrap_or(fixture_command)
            .replace(argument, private_path);
        let command = format!("env XRPL_TEST_MARKER={private_env} {command}");
        assert!(command.contains(private_path));
        let controls = controls_with_targets(
            &output,
            vec![
                serde_json::json!({"target_kind":"extension","target_id":"command.xrpl-muse-skill","state":"enabled"}),
                serde_json::json!({"target_kind":"permission","target_id":permission,"state":"disabled"}),
            ],
        );
        let result = crate::pretool::evaluate_pre_tool_envelope_with_extensions(
            "claude-code",
            "PreToolUse",
            &serde_json::json!({"tool_name":"Bash","tool_input":{"command":command}}),
            Some(&controls),
            None,
        );
        assert_eq!(result.minimum_action, "block", "{case_id}");
        let observations = result.command_extensions.unwrap();
        assert!(
            observations
                .observations
                .iter()
                .any(|row| row.rule_id == rule_id && row.effective_segment_indexes == [0]),
            "{case_id}"
        );
        let evidence = serde_json::to_string(&observations).unwrap();
        let stored_binding = serde_json::to_string(&observations.binding).unwrap();
        for text in [&catalog, &evidence, &stored_binding] {
            for private in [command.as_str(), private_path, private_env] {
                assert!(!text.contains(private), "{case_id}");
            }
        }
    }
}

#[test]
fn synthetic_extension_needs_only_data_and_existing_native_operations() {
    let output = compiled();
    let extension = output.program["extensions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|extension| extension["extension_id"] == "command.example-cli")
        .unwrap();
    assert_eq!(extension["trust_class"], "external");
    assert_eq!(extension["activation"], "opt-in");
    assert_eq!(
        output.catalog[0]["permissions"][0]["rule_ids"],
        serde_json::json!(["command.example-cli.destroy"])
    );
    let program =
        NativeCommandProgram::from_packaged_bytes(&serde_json::to_vec(&output.program).unwrap())
            .unwrap();
    for (command, enabled, blocked, action, effective_segments) in [
        ("example-cli destroy", false, false, "review", vec![]),
        ("example-cli destroy", true, false, "review", vec![0]),
        ("example-cli inspect", true, false, "review", vec![]),
        (
            "example-cli destroy --dry-run",
            true,
            false,
            "review",
            vec![],
        ),
        (
            "example-cli destroy --dry-run; example-cli destroy",
            true,
            false,
            "review",
            vec![1],
        ),
        ("example-cli destroy", true, true, "block", vec![0]),
        ("example-cli destroy", false, false, "review", vec![]),
    ] {
        let model = parse_command(&CommandModelRequestV1 {
            command: command.to_owned(),
            dialect: "posix".to_owned(),
            transport: "shell_string".to_owned(),
            extraction_provenance: "native-source-independent-fixture".to_owned(),
        })
        .unwrap();
        let intrinsic = crate::pretool::evaluate_pre_tool_envelope(
            "claude-code",
            "PreToolUse",
            &serde_json::json!({"tool_name":"Bash","tool_input":{"command":command}}),
        );
        // The existing unknown-command floor is independent of this extension.
        // A dry-run variant may remove its owner's evidence, never that floor.
        assert_eq!(
            intrinsic.minimum_action, "review",
            "{command}: intrinsic policy"
        );
        let active = if enabled {
            BTreeSet::from(["command.example-cli".to_owned()])
        } else {
            BTreeSet::new()
        };
        let observed = program.observe(&model, &active, None).unwrap();
        let segments: Vec<_> = observed
            .observations
            .iter()
            .filter(|observation| observation.rule_id == "command.example-cli.destroy")
            .flat_map(|observation| observation.effective_segment_indexes.iter().copied())
            .collect();
        assert_eq!(
            segments, effective_segments,
            "{command}: extension evidence"
        );
        let result = crate::pretool::evaluate_pre_tool_envelope_with_extensions(
            "claude-code",
            "PreToolUse",
            &serde_json::json!({"tool_name":"Bash","tool_input":{"command":command}}),
            Some(&controls(&output, enabled, blocked)),
            None,
        );
        assert_eq!(
            result.minimum_action, action,
            "{command}; enabled={enabled}; blocked={blocked}"
        );
    }
}

#[test]
fn repeated_and_format_only_builds_have_identical_artifacts() {
    let compact = serde_json::to_vec(&serde_json::from_slice::<Value>(EXAMPLE).unwrap()).unwrap();
    let first = serde_json::to_vec(&compiled()).unwrap();
    let second = serde_json::to_vec(&compile_addition(&[&compact], TRUST).unwrap()).unwrap();
    assert_eq!(first, second);
    assert_eq!(first, serde_json::to_vec(&compiled()).unwrap());
}

#[test]
fn rule_ownership_trust_cycles_and_unknown_fields_fail_before_artifact_creation() {
    for mutation in 0..7 {
        let mut source: Value = serde_json::from_slice(EXAMPLE).unwrap();
        let extension = &mut source["extension"];
        match mutation {
            0 => {
                extension["rules"][0]["permission_id"] =
                    serde_json::json!("command.foreign.permission.destroy")
            }
            1 => extension["trust_class"] = serde_json::json!("first-party"),
            2 => extension["dependencies"] = serde_json::json!(["command.missing"]),
            3 => {
                extension["permissions"][0]["implied_permissions"] =
                    serde_json::json!(["command.example-cli.permission.destroy"])
            }
            4 => extension["required"] = Value::Bool(true),
            5 => {
                extension["rules"][0]["matcher"]["op"] = serde_json::json!("arbitrary-callback.v1")
            }
            _ => {
                extension["rules"][0]["native_capability"] =
                    serde_json::json!("command.git.push.v1")
            }
        }
        assert!(
            compile_addition(&[&serde_json::to_vec(&source).unwrap()], TRUST).is_err(),
            "mutation {mutation}"
        );
    }
}

#[test]
fn native_implementation_and_source_identity_both_bind_the_program() {
    let first = compiled();
    assert_eq!(
        first.implementation_digest,
        env!("GUARD_COMMAND_SOURCE_IMPLEMENTATION")
    );
    assert_eq!(first.implementation_digest.len(), 64);
    let mut source: Value = serde_json::from_slice(EXAMPLE).unwrap();
    source["extension"]["rules"][0]["matcher"]["config"]["required_arguments"] =
        serde_json::json!(["remove"]);
    let second = compile_addition(&[&serde_json::to_vec(&source).unwrap()], TRUST).unwrap();
    assert_ne!(first.source_digest, second.source_digest);
    assert_ne!(
        first.program["authoring_semantics_digest"],
        second.program["authoring_semantics_digest"]
    );
    assert_ne!(
        first.program["program_digest"],
        second.program["program_digest"]
    );
}

#[test]
fn changed_semantic_authority_rejects_previously_bound_controls() {
    let original = compiled();
    let mut binding: NativeCommandControlBindingV1 = serde_json::from_value(serde_json::json!({
        "schema":"guard.native-command-control-binding.v1",
        "program_digest":original.program["program_digest"],
        "catalog_digest":original.program["catalog_digest"],
        "trust_digest":original.program["trust_digest"],
        "health":"protected","revision":1,"managed_revision":0,"effective_digest":"",
        "layers":[],
    }))
    .unwrap();
    binding.effective_digest = binding.compute_effective_digest().unwrap();
    let mut candidate = original.program;
    // Model an implementation fingerprint change with identical rule/config
    // data. Recompute a valid program identity; do not rely on hash tampering.
    candidate["authoring_semantics_digest"] = serde_json::json!("a".repeat(64));
    candidate.as_object_mut().unwrap().remove("program_digest");
    candidate["program_digest"] = serde_json::json!(digest_canonical_bytes(
        PROGRAM_DOMAIN,
        &serde_json::to_vec(&candidate).unwrap()
    ));
    let program = Arc::new(
        NativeCommandProgram::from_packaged_bytes(&serde_json::to_vec(&candidate).unwrap())
            .unwrap(),
    );
    assert_eq!(
        CompiledNativeCommandControls::for_program(&binding, program).unwrap_err(),
        "native_command_program_binding_mismatch"
    );
}

#[test]
fn source_icons_are_preserved_and_remain_allowlisted() {
    let mut source: Value = serde_json::from_slice(EXAMPLE).unwrap();
    let icon = serde_json::json!({"kind":"react-icon","name":"HiMiniCube","background":"#1D4ED8"});
    source["extension"]["icon"] = icon.clone();
    let output = compile_addition(&[&serde_json::to_vec(&source).unwrap()], TRUST).unwrap();
    assert_eq!(output.catalog[0]["icon"], icon);
    assert_eq!(output.descriptors[0]["icon"], icon);
    source["extension"]["icon"]["name"] = serde_json::json!("UnreviewedComponent");
    assert!(compile_addition(&[&serde_json::to_vec(&source).unwrap()], TRUST).is_err());
    source["extension"]["icon"] = serde_json::json!({"kind":"none","callback":"execute"});
    assert!(compile_addition(&[&serde_json::to_vec(&source).unwrap()], TRUST).is_err());
}

#[test]
fn external_publisher_attribution_is_preserved_without_granting_trust() {
    let mut source: Value = serde_json::from_slice(EXAMPLE).unwrap();
    source["extension"]["publisher"] = serde_json::json!({
        "id":"community.example","display_name":"Example Contributor","url":"https://example.com"
    });
    source["extension"]["homepage"] = serde_json::json!("https://example.com/project");
    source["extension"]["license"] = serde_json::json!("MIT");
    let output = compile_addition(&[&serde_json::to_vec(&source).unwrap()], TRUST).unwrap();
    assert_eq!(
        output.catalog[0]["publisher"]["displayName"],
        "Example Contributor"
    );
    assert_eq!(output.catalog[0]["trust_class"], "external");
    assert_eq!(output.catalog[0]["activation"], "opt-in");
    assert_eq!(
        output.descriptors[0]["homepage"],
        "https://example.com/project"
    );
    assert_eq!(output.descriptors[0]["license"], "MIT");
    source["extension"]["publisher"]["id"] = serde_json::json!("hol");
    assert!(compile_addition(&[&serde_json::to_vec(&source).unwrap()], TRUST).is_err());
}

const FILESYSTEM_MCP: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../contributions/mcp-servers/mcp.filesystem.json"
));
const REMOTE_MCP: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../contributions/mcp-servers/mcp.instapods.json"
));

#[test]
fn canonical_mcp_inputs_preserve_native_fields_and_remain_opt_in() {
    let baseline: Value = serde_json::from_slice(packaged_command_program_bytes()).unwrap();
    let mut metadata =
        serde_json::from_slice::<Value>(crate::native_command_catalog::embedded_catalog_bytes())
            .unwrap()["catalog"]
            .as_array()
            .unwrap()
            .clone();
    for bytes in [FILESYSTEM_MCP, REMOTE_MCP] {
        let lowered = mcp::lower(bytes).unwrap();
        assert!(!baseline["extensions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["extension_id"] == lowered.document.extension.extension_id));
        let ids = BTreeSet::from([lowered.document.extension.extension_id.clone()]);
        let permissions = lowered
            .document
            .extension
            .permissions
            .iter()
            .map(|permission| permission.permission_id.clone())
            .collect();
        let pack = catalog::compile_pack(&[], &[bytes], TRUST, (&ids, &permissions)).unwrap();
        let original = &pack.program["extensions"][0];
        assert_eq!(original["activation"], "opt-in");
        metadata.extend(pack.catalog.as_array().unwrap().iter().cloned());
        assert_eq!(lowered.wire, original["mcp"]);
        assert_eq!(
            lowered.document.extension.permissions[0].permission_id,
            original["permissions"][0]["permission_id"]
        );
    }
    let mut source: Value = serde_json::from_slice(FILESYSTEM_MCP).unwrap();
    source["id"] = serde_json::json!("mcp.authoring-fixture");
    source["launch"]["package"] = serde_json::json!("@example/offline-authoring-fixture");
    let output =
        compile_addition_with_mcp(&[], &[&serde_json::to_vec(&source).unwrap()], TRUST).unwrap();
    assert_eq!(output.catalog[0]["activation"], "opt-in");
    assert_eq!(
        output.catalog[0]["permissions"][0]["baseline_floor"],
        "review"
    );
    assert_eq!(output.catalog[0]["permissions"][0]["configurable"], false);
    assert!(output.descriptors.is_empty());
    source["launch"]["package"] = serde_json::json!("@modelcontextprotocol/server-filesystem");
    let context = baseline::ValidationBase {
        catalog: metadata,
        programs: vec![],
    };
    assert!(matches!(
        context.prepare(&[], &[&serde_json::to_vec(&source).unwrap()], false),
        Err("command_source_mcp_package_duplicate")
    ));
}

#[test]
fn canonical_mcp_sources_reject_remote_allow_and_unknown_fields() {
    let mut source: Value = serde_json::from_slice(REMOTE_MCP).unwrap();
    source["tools"][0]["state"] = serde_json::json!("allow");
    assert!(matches!(
        mcp::lower(&serde_json::to_vec(&source).unwrap()),
        Err("command_source_mcp_tool_invalid")
    ));
    source["tools"][0]["state"] = serde_json::json!("review");
    source["launch"]["execute"] = serde_json::json!("callback");
    assert!(matches!(
        mcp::lower(&serde_json::to_vec(&source).unwrap()),
        Err("command_source_mcp_contract_invalid")
    ));
}

#[test]
fn direct_mcp_compiles_and_only_tightens_locally_enabled_mcp_calls() {
    let mut source: Value = serde_json::from_slice(FILESYSTEM_MCP).unwrap();
    source["id"] = serde_json::json!("mcp.native-fixture");
    source["launch"] = serde_json::json!({"kind":"direct-command","command":"fixture-mcp"});
    let bytes = serde_json::to_vec(&source).unwrap();
    let output = compile_addition_with_mcp(&[], &[&bytes], TRUST).unwrap();
    assert_eq!(output.catalog[0]["trust_class"], "external");
    assert_eq!(output.catalog[0]["activation"], "opt-in");
    assert_eq!(
        output.catalog[0]["permissions"][0]["example_command"],
        "fixture-mcp"
    );
    let program = Arc::new(
        NativeCommandProgram::from_packaged_bytes(&serde_json::to_vec(&output.program).unwrap())
            .unwrap(),
    );
    for (kind, state, tool, observed) in [
        (
            "local-admin",
            "enabled",
            "mcp__native-fixture__write_file",
            true,
        ),
        (
            "local-admin",
            "disabled",
            "mcp__native-fixture__write_file",
            false,
        ),
        (
            "signed-cloud",
            "enabled",
            "mcp__native-fixture__write_file",
            false,
        ),
        ("local-admin", "enabled", "Bash", false),
        (
            "local-admin",
            "enabled",
            "mcp__unrelated__write_file",
            false,
        ),
    ] {
        let mut binding: NativeCommandControlBindingV1 = serde_json::from_value(serde_json::json!({
            "schema":"guard.native-command-control-binding.v1",
            "program_digest":program.program_digest,"catalog_digest":program.catalog_digest,
            "trust_digest":program.trust_digest,"health":"protected","revision":1,
            "managed_revision":0,"effective_digest":"",
            "layers":[{"schema_version":"1.0.0","kind":kind,"catalog_digest":program.catalog_digest,
                "global_lockdown":false,"controls":[{"target_kind":"extension",
                "target_id":"command.mcp-native-fixture","state":state}]}]
        })).unwrap();
        binding.effective_digest = binding.compute_effective_digest().unwrap();
        let controls =
            CompiledNativeCommandControls::for_program(&binding, program.clone()).unwrap();
        let model = parse_command(&CommandModelRequestV1 {
            command: "fixture-mcp --root /tmp/example".into(),
            dialect: "posix".into(),
            transport: "shell_string".into(),
            extraction_provenance: "native-mcp-test".into(),
        })
        .unwrap();
        let intrinsic = crate::pretool::evaluate_pre_tool_envelope(
            "claude-code",
            "PreToolUse",
            &serde_json::json!({"tool_name":tool,"tool_input":{}}),
        );
        let result = controls.apply_with_tool(
            Some(&model),
            intrinsic,
            Some(tool),
            &["fixture-mcp".into()],
            None,
        );
        let evidence = result.command_extensions.as_ref().unwrap();
        assert!(evidence.evaluation_error.is_none());
        assert_eq!(
            evidence.binding.observation_count > 0,
            observed,
            "{kind}/{state}/{tool}"
        );
        if observed {
            assert_eq!(result.minimum_action, "block");
        }
    }
    let mut duplicate = source.clone();
    duplicate["id"] = serde_json::json!("mcp.duplicate-native-fixture");
    assert!(matches!(
        compile_addition_with_mcp(
            &[],
            &[&bytes, &serde_json::to_vec(&duplicate).unwrap()],
            TRUST
        ),
        Err("command_source_mcp_command_duplicate")
    ));
    source["tools"][0]["state"] = serde_json::json!("allow");
    assert!(matches!(
        mcp::lower(&serde_json::to_vec(&source).unwrap()),
        Err("command_source_mcp_tool_invalid")
    ));
}

#[test]
fn direct_mcp_rejects_noncanonical_commands_and_launch_arguments() {
    let mut source: Value = serde_json::from_slice(FILESYSTEM_MCP).unwrap();
    source["launch"] = serde_json::json!({"kind":"direct-command","command":"fixture-mcp"});
    for command in [
        "",
        "../fixture-mcp",
        "/bin/fixture-mcp",
        "fixture-mcp.exe",
        "fixture-mcp.cmd",
        "fixture-mcp.bat",
        "fixture-mcp --serve",
        "Fixture",
        "sh",
        "bash",
        "node",
        "python",
        "docker",
        "npx",
        "uv",
        "cargo",
        "python3.11",
        "pythonw",
        "py",
        "nodejs",
        "node20",
        "java17",
        "lua5.4",
        "ksh",
        "csh",
        "tcsh",
        "tsx",
        "ts-node",
        "sudo",
        "busybox",
        "é",
        "a..b",
        "a.",
        "-a",
        "a\n",
        &"a".repeat(129),
    ] {
        source["launch"]["command"] = serde_json::json!(command);
        assert!(
            matches!(
                mcp::lower(&serde_json::to_vec(&source).unwrap()),
                Err("command_source_mcp_launcher_invalid")
            ),
            "{command}"
        );
    }
    source["launch"]["command"] = serde_json::json!("fixture-mcp");
    source["launch"]["args"] = serde_json::json!(["--serve"]);
    assert!(matches!(
        mcp::lower(&serde_json::to_vec(&source).unwrap()),
        Err("command_source_mcp_contract_invalid")
    ));
}

#[test]
fn first_party_display_name_does_not_change_trust_digest() {
    let mut trust: Value = serde_json::from_slice(TRUST).unwrap();
    trust["classes"]["first-party"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!("command.example-cli"));
    let shown = compile_addition(&[EXAMPLE], &serde_json::to_vec(&trust).unwrap()).unwrap();
    assert_eq!(shown.catalog[0]["publisher"]["id"], "hol");
    assert_eq!(shown.catalog[0]["publisher"]["displayName"], "HOL");
    trust["publishers"]["hol"]["displayName"] = serde_json::json!("Hashgraph Online");
    let previous = compile_addition(&[EXAMPLE], &serde_json::to_vec(&trust).unwrap()).unwrap();
    assert_eq!(
        previous.catalog[0]["publisher"]["displayName"],
        "Hashgraph Online"
    );
    assert_eq!(
        shown.program["trust_digest"],
        previous.program["trust_digest"]
    );
    trust["classes"]["first-party"]
        .as_array_mut()
        .unwrap()
        .retain(|id| id != "command.example-cli");
    trust["classes"]["trusted-library"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!("command.example-cli"));
    let moved = compile_addition(&[EXAMPLE], &serde_json::to_vec(&trust).unwrap()).unwrap();
    assert_ne!(shown.program["trust_digest"], moved.program["trust_digest"]);
}

#[test]
fn external_publisher_display_name_changes_trust_digest() {
    let mut source: Value = serde_json::from_slice(EXAMPLE).unwrap();
    source["extension"]["publisher"] = serde_json::json!({
        "id":"community.example","display_name":"Example Contributor"
    });
    let named = compile_addition(&[&serde_json::to_vec(&source).unwrap()], TRUST).unwrap();
    source["extension"]["publisher"]["display_name"] = serde_json::json!("Renamed Contributor");
    let renamed = compile_addition(&[&serde_json::to_vec(&source).unwrap()], TRUST).unwrap();
    assert_eq!(named.catalog[0]["trust_class"], "external");
    assert_ne!(
        named.program["trust_digest"],
        renamed.program["trust_digest"]
    );
    source["extension"]["publisher"]["id"] = serde_json::json!("hol");
    assert!(compile_addition(&[&serde_json::to_vec(&source).unwrap()], TRUST).is_err());
}

#[test]
fn a_tee_stage_keeps_its_pipeline_evidence_when_the_rewrite_does_not_settle() {
    // `cmd | tee PATH` is evaluated as `cmd > PATH`, but a target the
    // redirect projection cannot bound leaves the redirect in the text, and
    // the shell parser models no segments for it. The pipeline's own
    // segments carry the extension evidence, so the unsettled rewrite must
    // not replace them.
    let output = compiled();
    let result = crate::pretool::evaluate_pre_tool_envelope_with_extensions(
        "claude-code",
        "PreToolUse",
        &serde_json::json!({
            "tool_name": "Bash",
            "tool_input": {"command": "example-cli destroy | tee destroy.log"},
        }),
        Some(&controls(&output, true, false)),
        None,
    );
    assert_eq!(result.minimum_action, "review");
    let segments: Vec<_> = result
        .command_extensions
        .as_ref()
        .into_iter()
        .flat_map(|batch| &batch.observations)
        .filter(|observation| observation.rule_id == "command.example-cli.destroy")
        .flat_map(|observation| observation.effective_segment_indexes.iter().copied())
        .collect();
    assert_eq!(segments, vec![0]);
}
