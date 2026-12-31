use super::*;

#[test]
fn rejects_encrypted_payload_reference_before_a_tool_runs() {
    let error = evaluate_isolated(envelope(
        "PreToolUse",
        serde_json::json!({
            "guard_payload_ref": {
                "version": 1,
                "path": "/tmp/hol-guard-hook-payload-0000/payload.bin",
                "sha256": "0".repeat(64),
                "encoding": "json"
            }
        }),
    ))
    .unwrap_err();
    assert_eq!(error, "native_hook_encrypted_payload_unsupported");
}

#[cfg(unix)]
#[test]
fn reviews_a_large_tool_result_through_its_encrypted_reference() {
    // `node --help` output pushes an Oh My Pi PostToolUse past the inline
    // cap, so the extension sends an encrypted reference instead. The
    // resident reviews the output that reference names, secrets included.
    let usage = "Usage: node [options] [ script.js ] [arguments]\n".repeat(600);
    for (output, decision) in [
        (usage.clone(), "allow"),
        (format!("{usage}ghp_{}\n", "A".repeat(36)), "deny"),
    ] {
        let inner = serde_json::json!({
            "hook_event_name": "PostToolUse",
            "tool_name": "bash",
            "tool_input": {"command": "node --help"},
            "tool_response": output,
        });
        let (_directory, outer) = crate::edge_payload_reference::tests::written_reference(&inner);
        let mut request = envelope("PostToolUse", outer);
        request.harness = "omp".into();
        let bytes = evaluate_isolated(request).unwrap();
        let result: GuardHookEdgeResultV2 = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(result.event_name, "PostToolUse");
        assert_eq!(
            result.payload_kind,
            GuardHookPayloadKindV2::EncryptedPayloadRef
        );
        assert_eq!(result.result["decision"], decision, "{}", result.result);
    }
}

#[cfg(unix)]
#[test]
fn large_task_results_reach_policy_through_an_encrypted_reference() {
    use crate::policy_enforcement::tests::{policy, snapshot};

    let policy = AdmittedPolicySnapshot::new(snapshot(policy("allow"))).unwrap();
    let inner = serde_json::json!({
        "hook_event_name": "PostToolUse",
        "tool_name": "todo",
        "tool_input": {"op": "list"},
        "tool_response": [{"type": "text", "text": "Check documentation.\n".repeat(1300)}]
    });
    let (_directory, outer) = crate::edge_payload_reference::tests::written_reference(&inner);
    let mut request = envelope("PostToolUse", outer);
    request.harness = "omp".into();
    let home = request.source.guard_home.clone();
    let bytes = evaluate_validated_envelope(request, Some(&policy), None, (), false);
    std::fs::remove_dir_all(home).unwrap();
    let result: GuardHookEdgeResultV2 = serde_json::from_slice(&bytes.unwrap()).unwrap();
    assert_eq!(
        result.payload_kind,
        GuardHookPayloadKindV2::EncryptedPayloadRef
    );
    assert_eq!(result.result["decision"], "allow", "{}", result.result);
}

#[cfg(unix)]
#[test]
fn encrypted_task_results_distinguish_host_path_from_tool_path() {
    use crate::policy_enforcement::tests::{policy, snapshot};

    let policy = AdmittedPolicySnapshot::new(snapshot(policy("allow"))).unwrap();
    let stamp = serde_json::json!({
        "path": "/usr/bin",
        "environment_names": ["PATH"],
        "environment_digest": "a".repeat(64),
        "library_search_paths": {}
    });
    for case in [
        "matching",
        "missing",
        "different",
        "extra",
        "tool_path",
        "sensitive",
    ] {
        let mut inner = serde_json::json!({
            "hook_event_name": "PostToolUse",
            "tool_name": "todo",
            "tool_input": {"op": "append", "phase": "Docs", "items": ["Check examples"]},
            "tool_response": [{"type": "text", "text": "Check documentation.\n".repeat(1300)}],
            "guard_execution_environment": stamp,
            "is_error": false
        });
        match case {
            "different" => inner["guard_execution_environment"]["path"] = "/bin".into(),
            "extra" => inner["guard_execution_environment"]["command"] = "example".into(),
            "tool_path" => inner["tool_input"]["path"] = "example.txt".into(),
            "sensitive" => {
                inner["tool_response"][0]["text"] = format!(
                    "{}ghp_{}",
                    "Check documentation.\n".repeat(1300),
                    "A".repeat(36)
                )
                .into()
            }
            _ => {}
        }
        let (_directory, outer) = crate::edge_payload_reference::tests::written_reference(&inner);
        let mut request = envelope("PostToolUse", outer);
        request.harness = "omp".into();
        if case != "missing" {
            request.source.execution_environment =
                Some(serde_json::from_value(stamp.clone()).unwrap());
        }
        let home = request.source.guard_home.clone();
        let bytes = evaluate_validated_envelope(request, Some(&policy), None, (), false);
        std::fs::remove_dir_all(home).unwrap();
        let result: GuardHookEdgeResultV2 = serde_json::from_slice(&bytes.unwrap()).unwrap();
        assert_eq!(
            result.result["decision"] == "allow",
            case == "matching",
            "{case}: {}",
            result.result
        );
    }
}

#[cfg(unix)]
#[test]
fn refuses_a_reference_whose_payload_names_another_event() {
    let inner = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "bash",
        "tool_input": {"command": "node --help"},
    });
    let (_directory, mut outer) = crate::edge_payload_reference::tests::written_reference(&inner);
    let record = outer.as_object_mut().unwrap();
    record.remove("hook_event_name");
    record.insert("event".into(), serde_json::json!("PostToolUse"));
    let error = evaluate_isolated(envelope("PostToolUse", outer)).unwrap_err();
    assert_eq!(error, "native_hook_event_mismatch");
}

/// A file read too large to inline keeps its file reference inside the
/// encrypted one, so Guard reads and scans the whole file as for a small read.
#[cfg(unix)]
#[test]
fn reviews_a_large_file_read_through_its_encrypted_reference() {
    use crate::policy_enforcement::tests::{policy, snapshot};
    use sha2::{Digest, Sha256};

    let policy = AdmittedPolicySnapshot::new(snapshot(policy("allow"))).unwrap();
    let rows = "row of plain words here\n".repeat(1200);
    let numbered = |text: &str| {
        text.lines()
            .enumerate()
            .map(|(index, line)| format!("{}:{line}", index + 1))
            .collect::<Vec<_>>()
            .join("\n")
    };
    // The credential sits past the first 12,000 characters.
    let secret = format!("{rows}ghp_{}\n", "A".repeat(36));
    for (file, output, decision, code) in [
        (&rows, rows.clone(), "allow", "source_full_scan_allow"),
        (&rows, numbered(&rows), "allow", "output_scan_allow"),
        (&secret, secret.clone(), "deny", "source_secret_match"),
        (&secret, numbered(&secret), "deny", "source_secret_match"),
    ] {
        let workspace = tempfile::tempdir().unwrap();
        let path = workspace.path().join("rows.md");
        std::fs::write(&path, file).unwrap();
        let digest = hex::encode(Sha256::digest(output.as_bytes()));
        let inner = serde_json::json!({
            "hook_event_name": "PostToolUse",
            "tool_name": "read",
            "tool_input": {"path": path.to_str().unwrap()},
            "tool_response": [{"type": "text", "text": output}],
            "guard_source_ref": {
                "version": 1,
                "kind": "source_file",
                "path": path.to_str().unwrap(),
                "tool_input_path": path.to_str().unwrap(),
                "output_sha256": digest,
                "output_chars": output.chars().count(),
            },
        });
        let (_directory, outer) = crate::edge_payload_reference::tests::written_reference(&inner);
        let mut request = envelope("PostToolUse", outer);
        request.harness = "omp".into();
        request.source.cwd = Some(workspace.path().to_string_lossy().into_owned());
        let home = request.source.guard_home.clone();
        let bytes = evaluate_validated_envelope(request, Some(&policy), None, (), false);
        std::fs::remove_dir_all(home).unwrap();
        let result: GuardHookEdgeResultV2 = serde_json::from_slice(&bytes.unwrap()).unwrap();
        assert_eq!(
            result.payload_kind,
            GuardHookPayloadKindV2::EncryptedPayloadRef
        );
        assert_eq!(result.result["decision"], decision, "{}", result.result);
        assert_eq!(result.result["reason_code"], code, "{}", result.result);
        let proof = (decision == "allow").then_some(digest);
        assert_eq!(
            result.result["reviewed_output_sha256"].as_str(),
            proof.as_deref()
        );
    }
}
