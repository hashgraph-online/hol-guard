//! Parity and unit coverage for the native approval-context digest op.

use super::*;
use crate::context_digest_json::python_float_repr;
use guard_contracts::CONTEXT_COMPONENT_MAX_BYTES;
use serde_json::{json, Map, Value};

const PARITY_FIXTURE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../tests/fixtures/context-digest-parity/cases.v1.json"
));

fn corpus() -> Value {
    serde_json::from_str(PARITY_FIXTURE).expect("context digest parity fixture must parse")
}

fn request_for(kind: ContextDigestKindV1) -> ContextDigestRequestV1 {
    ContextDigestRequestV1 {
        schema: CONTEXT_DIGEST_REQUEST_SCHEMA.to_owned(),
        request_id: "parity".to_owned(),
        kind,
    }
}

fn components_of(value: &Value, ext_digest: &str) -> ContextDigestComponentsV1 {
    ContextDigestComponentsV1 {
        identity: value.get("identity").cloned().unwrap_or(Value::Null),
        content: value.get("content").cloned().unwrap_or(Value::Null),
        capabilities: value.get("capabilities").cloned().unwrap_or(Value::Null),
        policy: value.get("policy").cloned().unwrap_or(Value::Null),
        sandbox: value.get("sandbox").cloned().unwrap_or(Value::Null),
        extension_control_digest: ext_digest.to_owned(),
    }
}

fn evaluate(request: ContextDigestRequestV1) -> ContextDigestResultV1 {
    let bytes = evaluate_context_digest_request(&request).expect("request must encode a result");
    serde_json::from_slice(&bytes).expect("result must decode")
}

#[test]
fn numeric_material_digest_survives_byte_and_resident_decoding() {
    let raw = br#"{"schema":"guard-context-digest-request.v1","request_id":"numeric-material","kind":"canonical_sha256","material":{"path":"/opt/neutral/data/\u65e5\u672c\u8a9e.txt","limits":[1.0,-0.0,1e-7,1208925819614629174706177],"nested":{"empty":{},"missing":null}},"prefix":null}"#;
    let direct: ContextDigestResultV1 =
        serde_json::from_slice(&evaluate_context_digest_bytes(raw).unwrap()).unwrap();
    assert_eq!(
        direct.digest.as_deref(),
        Some("45a81b629ceaf4ac265f6b340e5bb09c9f2f55bf3c6748c9cf9236470e84ff1c")
    );
    let request: Value = serde_json::from_slice(raw).unwrap();
    let envelope =
        serde_json::to_vec(&json!({"operation": "context_digest", "request": request})).unwrap();
    let resident: ContextDigestResultV1 = serde_json::from_slice(
        &crate::resident_ops::evaluate_resident_bytes(&envelope, None).unwrap(),
    )
    .unwrap();
    assert_eq!(resident.digest, direct.digest);
}

#[test]
fn blood_approval_token_binds_source_and_pin() {
    use guard_command::package_approval::{
        package_approval_identity, PackageApprovalIdentityInput,
    };
    use guard_command::package_execution_context::PackageExecutionContext;
    use guard_command::package_intent_common::build_package_request_artifact;
    use guard_command::package_intent_parser::parse_package_intent;

    let token = |query: &str, pin: &str| {
        let command =
            format!("blood pkg add https://example.org/lib.git?ref={query} --hash blake3:{pin}");
        let intent = parse_package_intent(&command, None, None, None, None).unwrap();
        let artifact = build_package_request_artifact("cli", &intent, "", "workspace");
        let identity = package_approval_identity(&PackageApprovalIdentityInput {
            artifact_metadata: &artifact.metadata,
            evaluation: &json!({}),
            execution_context: &PackageExecutionContext {
                digest: "d".repeat(64),
                portable: false,
                components: Vec::new(),
                non_portable_reason: None,
            },
        });
        let input = components_of(&json!({"identity": identity}), &"a".repeat(64));
        Value::String(build_context_token(&input).unwrap())
    };
    let first = token("one", "a");
    assert_eq!(validate_context_tokens(&first, &token("one", "a")), None);
    for changed in [token("two", "a"), token("one", "b")] {
        assert_eq!(
            validate_context_tokens(&first, &changed).as_deref(),
            Some("approval_reuse_identity_changed")
        );
    }
}

#[test]
fn component_cases_match_python_tokens() {
    for case in corpus()["component_cases"].as_array().unwrap() {
        let components = components_of(
            &case["components"],
            case["extension_control_digest"].as_str().unwrap(),
        );
        let result = evaluate(request_for(
            ContextDigestKindV1::BuildApprovalContextToken { components },
        ));
        assert_eq!(result.status, "ok", "case {}", case["id"]);
        let expected = case["token"].as_str().unwrap();
        let actual = result.token.as_deref().unwrap();
        assert_eq!(actual, expected, "case {}", case["id"]);
    }
}

/// Project a corpus `values` input the way the Python transport shim does:
/// mappings become caller-ordered `["key", value]` pairs; everything else
/// passes through unchanged for the typed rejection boundary.
fn wire_values(values: &Value) -> Value {
    match values {
        Value::Object(entries) => Value::Array(
            entries
                .iter()
                .map(|(key, value)| Value::Array(vec![Value::String(key.clone()), value.clone()]))
                .collect(),
        ),
        other => other.clone(),
    }
}

#[test]
fn value_cases_match_python_digests() {
    for case in corpus()["value_cases"].as_array().unwrap() {
        // Order-sensitive cases carry an explicit wire projection; the Python
        // adapter derives the same pairs from the `values` mapping in
        // insertion order, which this fallback mirrors for unordered cases.
        let values = case
            .get("wire_values")
            .cloned()
            .or_else(|| case.get("values").map(wire_values));
        let configured_keys = case
            .get("configured_keys")
            .and_then(Value::as_array)
            .map(|keys| {
                keys.iter()
                    .map(|key| key.as_str().unwrap().to_owned())
                    .collect::<Vec<_>>()
            });
        let kind = match case["domain"].as_str().unwrap() {
            "environment" => ContextDigestKindV1::ConfiguredEnvironmentHash {
                values,
                configured_keys,
            },
            "headers" => ContextDigestKindV1::ConfiguredHeadersHash {
                values,
                configured_keys,
            },
            other => panic!("unknown domain {other}"),
        };
        let result = evaluate(request_for(kind));
        match case.get("error") {
            Some(_) => {
                assert_eq!(result.status, "error", "case {}", case["id"]);
                assert_eq!(result.code, ERR_VALUES, "case {}", case["id"]);
            }
            None => {
                assert_eq!(result.status, "ok", "case {}", case["id"]);
                assert_eq!(
                    result.digest.as_deref(),
                    case["digest"].as_str(),
                    "case {}",
                    case["id"]
                );
            }
        }
    }
}

#[test]
fn argv_cases_match_python_digests() {
    for case in corpus()["argv_cases"].as_array().unwrap() {
        let argv = case["argv"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item.as_str().unwrap().to_owned())
            .collect();
        let result = evaluate(request_for(ContextDigestKindV1::LaunchArgvDigest { argv }));
        assert_eq!(result.status, "ok", "case {}", case["id"]);
        assert_eq!(
            result.digest.as_deref(),
            case["digest"].as_str(),
            "case {}",
            case["id"]
        );
    }
}
#[test]
fn canonical_sha256_cases_match_python_digests() {
    for case in corpus()["canonical_sha256_cases"].as_array().unwrap() {
        let material = case["material"].clone();
        let prefix = case
            .get("prefix")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let result = evaluate(request_for(ContextDigestKindV1::CanonicalSha256 {
            material,
            prefix,
        }));
        assert_eq!(result.status, "ok", "case {}", case["id"]);
        assert_eq!(
            result.digest.as_deref(),
            case["digest"].as_str(),
            "case {}",
            case["id"]
        );
    }
}

#[test]
fn opaque_material_cases_match_python_digests() {
    for case in corpus()["opaque_material_cases"].as_array().unwrap() {
        let material = case["material"].as_str().unwrap().to_owned();
        let result = evaluate(request_for(ContextDigestKindV1::OpaqueMaterialDigest {
            material,
        }));
        assert_eq!(result.status, "ok", "case {}", case["id"]);
        assert_eq!(
            result.digest.as_deref(),
            case["digest"].as_str(),
            "case {}",
            case["id"]
        );
    }
}

#[test]
fn mcp_arguments_projection_cases_match_python() {
    for case in corpus()["mcp_arguments_projection_cases"]
        .as_array()
        .unwrap()
    {
        let arguments = case["arguments"].clone();
        let arguments = if arguments.is_null() {
            // `null` in the fixture encodes "no arguments key" — serde maps
            // absent and `null` to `None`, matching `params.get("arguments")`.
            None
        } else {
            Some(arguments)
        };
        let projection =
            mcp_arguments_projection(case["tool_name"].as_str().unwrap(), arguments.as_ref())
                .unwrap_or_else(|code| panic!("case {}: {code}", case["id"]));
        assert_eq!(
            Some(projection.launch_target.as_str()),
            case["launch_target"].as_str(),
            "case {}",
            case["id"]
        );
        // The launch target embeds both the serialized safe arguments and the
        // raw-arguments digest.
        let serialized = case["serialized_arguments"].as_str().unwrap();
        let digest = case["digest"].as_str().unwrap();
        assert!(
            projection.launch_target.contains(serialized),
            "case {}",
            case["id"]
        );
        assert!(
            projection
                .launch_target
                .ends_with(&format!("[arguments-sha256:{digest}]")),
            "case {}",
            case["id"]
        );
        // `_safe_mcp_arguments(None)` yields `None`, projected as `null`.
        assert_eq!(
            projection.safe, case["safe_arguments"],
            "case {}",
            case["id"]
        );
    }
}

#[test]
fn mcp_redact_json_cases_match_python() {
    for case in corpus()["mcp_redact_json_cases"].as_array().unwrap() {
        let result = evaluate(request_for(ContextDigestKindV1::McpRedactJson {
            material: case["material"].clone(),
        }));
        assert_eq!(result.status, "ok", "case {}", case["id"]);
        assert_eq!(
            result.mcp_redacted_value.as_ref(),
            Some(&case["redacted"]),
            "case {}",
            case["id"]
        );
    }
}

#[test]
fn token_cases_match_python_parse() {
    for case in corpus()["token_cases"].as_array().unwrap() {
        let parsed = parse_context_token(&case["token"]);
        match case.get("parsed") {
            Some(Value::Null) | None => {
                assert!(parsed.is_none(), "case {}", case["id"]);
            }
            Some(expected) => {
                let parsed = parsed.unwrap_or_else(|| panic!("case {}", case["id"]));
                assert_eq!(parsed.identity, expected["identity"].as_str().unwrap());
                assert_eq!(parsed.content, expected["content"].as_str().unwrap());
                assert_eq!(
                    parsed.capabilities,
                    expected["capabilities"].as_str().unwrap()
                );
                assert_eq!(parsed.policy, expected["policy"].as_str().unwrap());
                assert_eq!(parsed.sandbox, expected["sandbox"].as_str().unwrap());
            }
        }
    }
}

/// The predicate the three remaining Python callers of the retired decoder
/// ask. It has to agree with the recorded Python parse on every token case,
/// including the malformed ones, because the callers used to read exactly that
/// verdict out of their own decoder.
#[test]
fn well_formed_verdict_matches_python_parse_on_every_token_case() {
    for case in corpus()["token_cases"].as_array().unwrap() {
        let result = evaluate(request_for(
            ContextDigestKindV1::ApprovalContextTokenWellFormed {
                token: case["token"].clone(),
            },
        ));
        let expected = !matches!(case.get("parsed"), Some(Value::Null) | None);
        assert_eq!(result.status, "ok", "case {}", case["id"]);
        assert_eq!(
            result.approval_context_token_well_formed,
            Some(expected),
            "case {}",
            case["id"]
        );
    }
}

/// A `false` verdict is an answer, not a missing one: the result contract has
/// to carry it rather than drop it as an empty field.
#[test]
fn a_false_well_formed_verdict_survives_the_result_contract() {
    let result = evaluate(request_for(
        ContextDigestKindV1::ApprovalContextTokenWellFormed {
            token: Value::String("legacy-artifact-hash".to_owned()),
        },
    ));
    assert_eq!(result.status, "ok");
    assert_eq!(result.approval_context_token_well_formed, Some(false));
}

#[test]
fn validation_cases_match_python_reasons() {
    for case in corpus()["validation_cases"].as_array().unwrap() {
        let result = evaluate(request_for(
            ContextDigestKindV1::ValidateApprovalContextTokens {
                saved_token: case["saved_token"].clone(),
                current_token: case["current_token"].clone(),
            },
        ));
        assert_eq!(result.status, "ok", "case {}", case["id"]);
        assert_eq!(
            result.validation_reason.as_deref(),
            case["reason"].as_str(),
            "case {}",
            case["id"]
        );
    }
}

#[test]
fn python_float_repr_matches_cpython() {
    let cases: [(f64, &str); 16] = [
        (0.0, "0.0"),
        (-0.0, "-0.0"),
        (1.0, "1.0"),
        (1.5, "1.5"),
        (0.1, "0.1"),
        (100.0, "100.0"),
        (1e15, "1000000000000000.0"),
        (1e16, "1e+16"),
        (1e-4, "0.0001"),
        (1e-5, "1e-05"),
        (1e300, "1e+300"),
        (-2.5e-7, "-2.5e-07"),
        (0.30000000000000004, "0.30000000000000004"),
        (1.7976931348623157e308, "1.7976931348623157e+308"),
        (5e-324, "5e-324"),
        (1234567890123456.0, "1234567890123456.0"),
    ];
    for (value, expected) in cases {
        assert_eq!(python_float_repr(value), expected, "value {value}");
    }
}

#[test]
fn canonical_json_escapes_like_cpython() {
    let mut out = Vec::new();
    write_canonical_json(
        &json!({"a": "café ☃ 😀", "b": "\u{0}\u{1f}\u{7f}\u{80}\"", "c": ["x\n", 1, true]}),
        &mut out,
    )
    .unwrap();
    let encoded = String::from_utf8(out).unwrap();
    assert_eq!(
        encoded,
        "{\"a\":\"caf\\u00e9 \\u2603 \\ud83d\\ude00\",\"b\":\"\\u0000\\u001f\\u007f\\u0080\\\"\",\"c\":[\"x\\n\",1,true]}"
    );
}

#[test]
fn token_parse_rejects_malformed_variants() {
    assert!(parse_context_token(&json!("not-a-token")).is_none());
    assert!(parse_context_token(&json!(42)).is_none());
    let prefix_only = APPROVAL_CONTEXT_TOKEN_PREFIX.to_string();
    assert!(parse_context_token(&json!(prefix_only)).is_none());
}

#[test]
fn token_parse_accepts_bool_version_for_python_parity() {
    // Python compares `payload.get("version") != 1` numerically, so a stored
    // token whose payload carries `"version": true` satisfies `True == 1`.
    // Pin that quirk: accepting it preserves legacy validation behavior.
    let bool_version_token = "guard-approval-context:v1:eyJjYXBhYmlsaXRpZXMiOiIwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwIiwiY29udGVudCI6IjAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAiLCJpZGVudGl0eSI6IjAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAiLCJwb2xpY3kiOiIwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwIiwic2FuZGJveCI6IjAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAiLCJ2ZXJzaW9uIjp0cnVlfQ";
    assert!(parse_context_token(&json!(bool_version_token)).is_some());
}

#[test]
fn schema_mismatch_fails_request() {
    let request = ContextDigestRequestV1 {
        schema: "wrong".to_owned(),
        request_id: "x".to_owned(),
        kind: ContextDigestKindV1::LaunchArgvDigest { argv: vec![] },
    };
    let error = evaluate_context_digest_request(&request).unwrap_err();
    assert_eq!(error, "native_context_digest_schema_mismatch");
}

#[test]
fn request_digest_is_order_independent() {
    let bytes_a = br#"{"schema":"guard-context-digest-request.v1","request_id":"r","kind":"launch_argv_digest","argv":["a","b"]}"#;
    let bytes_b = br#"{"request_id":"r","kind":"launch_argv_digest","argv":["a","b"],"schema":"guard-context-digest-request.v1"}"#;
    let result_a = evaluate_context_digest_bytes(bytes_a).unwrap();
    let result_b = evaluate_context_digest_bytes(bytes_b).unwrap();
    let decoded_a: ContextDigestResultV1 = serde_json::from_slice(&result_a).unwrap();
    let decoded_b: ContextDigestResultV1 = serde_json::from_slice(&result_b).unwrap();
    assert_eq!(decoded_a.request_sha256, decoded_b.request_sha256);
    assert_eq!(decoded_a.digest, decoded_b.digest);
}

#[test]
fn oversized_component_fails() {
    let mut components = Map::new();
    components.insert(
        "blob".to_owned(),
        Value::String("x".repeat(CONTEXT_COMPONENT_MAX_BYTES + 1)),
    );
    let request = request_for(ContextDigestKindV1::BuildApprovalContextToken {
        components: ContextDigestComponentsV1 {
            identity: Value::Object(components),
            content: Value::Null,
            capabilities: Value::Null,
            policy: Value::Null,
            sandbox: Value::Null,
            extension_control_digest: "0".repeat(64),
        },
    });
    let result = evaluate(request);
    assert_eq!(result.status, "error");
    assert_eq!(result.code, ERR_COMPONENT);
}

#[test]
fn guard_run_launch_plans_dedupe_adapter_commands_and_share_one_environment_digest() {
    let environment: std::collections::BTreeMap<String, String> =
        [("PATH".to_string(), "/usr/bin".to_string())]
            .into_iter()
            .collect();
    let result = evaluate(request_for(ContextDigestKindV1::GuardRunLaunchPlans {
        adapter_commands: vec![
            vec!["hol-guard-nonexistent".to_string(), "--go".to_string()],
            vec!["hol-guard-nonexistent".to_string(), "--go".to_string()],
            vec![],
        ],
        environment: environment.clone(),
        launch_cwd: "/".to_string(),
    }));
    let payload = result.guard_run_launch.expect("plans kind must answer");
    let plans = payload["plans"].as_array().expect("plans array");
    assert_eq!(plans.len(), 1, "duplicate and empty commands drop out");
    assert_eq!(
        plans[0]["environment_sha256"].as_str().expect("digest"),
        guard_command::guard_run_launch::guard_run_launch_environment_hash(&environment)
    );
    assert_eq!(plans[0]["launch_cwd"].as_str(), Some("/"));
    assert!(
        plans[0]["identity"].is_object(),
        "identity is content-bound"
    );
}

#[test]
fn guard_run_authorized_prefixes_answers_null_when_the_set_does_not_bind() {
    let bound = evaluate(request_for(
        ContextDigestKindV1::GuardRunAuthorizedPrefixes {
            plans: vec![guard_contracts::GuardRunLaunchPlanV1 {
                adapter_command: vec!["cli".to_string()],
                execution_command: vec!["/usr/bin/cli".to_string(), "cli".to_string()],
                environment_sha256: "s".to_string(),
                reusable: true,
            }],
        },
    ));
    assert_eq!(
        bound.guard_run_launch,
        Some(json!({"prefixes": [["/usr/bin/cli", "cli"]]}))
    );

    // The unbound verdict is an explicit JSON null, which Python reads as
    // "the authorized set does not bind". Decoding it into `Option<Value>`
    // collapses it to `None`, so assert on the wire bytes the caller sees.
    let unbound = evaluate_context_digest_request(&request_for(
        ContextDigestKindV1::GuardRunAuthorizedPrefixes {
            plans: vec![guard_contracts::GuardRunLaunchPlanV1 {
                adapter_command: vec!["cli".to_string()],
                execution_command: vec!["/usr/bin/cli".to_string(), "cli".to_string()],
                environment_sha256: "s".to_string(),
                reusable: false,
            }],
        },
    ))
    .expect("request must encode a result");
    let unbound: Value = serde_json::from_slice(&unbound).expect("result must decode");
    assert_eq!(
        unbound.get("guard_run_launch"),
        Some(&Value::Null),
        "Python requires the key to be present before reading the verdict"
    );
}

/// `argv_sha256` binds the argv exactly as typed, so a reporting-only option
/// gives the same install a different approval key. A package-manager launch
/// therefore also carries `binding_argv_sha256`, taken over the argv with the
/// manager's presentation options removed, and that is what the approval
/// material binds.
#[test]
fn a_quiet_package_manager_spelling_binds_the_loud_argv() {
    let identity_for = |args: &[&str], binding: bool| -> Value {
        let request = json!({
            "schema": CONTEXT_DIGEST_REQUEST_SCHEMA,
            "request_id": "package-binding",
            "kind": "runtime_launch_identity",
            "command": "uv",
            "args": args,
            "structured_command": true,
            "direct_executable": true,
            "search_path": null,
            "cwd": std::env::temp_dir().to_string_lossy(),
            "home_dir": null,
            "launch_env": {"PATH": ""},
            "package_manager_binding": binding,
        });
        let bytes = serde_json::to_vec(&request).unwrap();
        let result: Value =
            serde_json::from_slice(&evaluate_context_digest_bytes(&bytes).unwrap()).unwrap();
        assert_eq!(result["status"], json!("ok"));
        result["runtime_identity"].clone()
    };

    let loud = identity_for(&["sync", "--frozen", "--extra", "dev"], true);
    let quiet = identity_for(&["sync", "-q", "--frozen", "--extra", "dev"], true);
    assert_ne!(
        quiet["argv_sha256"], loud["argv_sha256"],
        "the typed argv still binds what the runtime launches"
    );
    assert_eq!(
        quiet["binding_argv_sha256"], loud["argv_sha256"],
        "the quiet spelling must bind the approval the loud one saved"
    );
    assert!(
        loud.get("binding_argv_sha256").is_none(),
        "a launch with nothing to strip keeps exactly the binding it has today"
    );

    // `-v` is `--version` for npm, so stripping it would collapse a no-op onto
    // a real install; and a caller that does not declare a package-manager
    // launch never gains the second digest.
    let npm = json!({
        "schema": CONTEXT_DIGEST_REQUEST_SCHEMA,
        "request_id": "package-binding",
        "kind": "runtime_launch_identity",
        "command": "npm",
        "args": ["install", "-v", "lodash"],
        "structured_command": true,
        "direct_executable": true,
        "search_path": null,
        "cwd": std::env::temp_dir().to_string_lossy(),
        "home_dir": null,
        "launch_env": {"PATH": ""},
        "package_manager_binding": true,
    });
    let npm: Value = serde_json::from_slice(
        &evaluate_context_digest_bytes(&serde_json::to_vec(&npm).unwrap()).unwrap(),
    )
    .unwrap();
    assert!(npm["runtime_identity"].get("binding_argv_sha256").is_none());

    let undeclared = identity_for(&["sync", "-q", "--frozen", "--extra", "dev"], false);
    assert!(undeclared.get("binding_argv_sha256").is_none());
}
