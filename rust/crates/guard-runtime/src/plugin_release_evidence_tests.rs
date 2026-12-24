use super::{compose, launch_digest, INVALID};
use serde_json::{json, Value};

const VECTORS: &str = include_str!("../testdata/plugin_release_evidence_vectors.json");

fn vectors() -> Value {
    serde_json::from_str(VECTORS).unwrap()
}

#[test]
fn exact_python_reference_body_hash_and_public_metadata() {
    for vector in vectors()["vectors"].as_array().unwrap() {
        let label = vector["label"].as_str().unwrap();
        let request = vector["request_json"].as_str().unwrap().as_bytes();
        let expected = vector["expected_json"].as_str().unwrap();
        let result = compose(request).unwrap_or_else(|error| panic!("{label}: {error}"));
        assert_eq!(result["body"], expected, "{label}");
        assert_eq!(result["sha256"], vector["expected_sha256"], "{label}");
        let body: Value = serde_json::from_str(expected).unwrap();
        assert_eq!(body["schema_version"], "plugin-release/v1");
        assert_eq!(body["sensitive_content_included"], false);
        assert_eq!(result["check_passed"], body["check_passed"]);
        assert_eq!(result["weighted_score"], body["weighted_score"]);
        assert_eq!(
            result["supported_runtimes"],
            body["runtimes"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|row| row["supported"] == true)
                .count()
        );
    }
}

#[test]
fn digest_matches_python_for_filtered_public_coordinates_only() {
    for (parts, expected) in [
        (
            &["weáther", "npx", "@acme/weather-mcp"][..],
            "50c6a2a409812012383389d3639f15a48d02e21eddba34e32d6885589ec621fe",
        ),
        (
            &["npm", "@acme/weather-mcp", "1.2"][..],
            "d17b465dc5c4079722f183d291e7d85875b15c1955d4e1962bcfda57261597ce",
        ),
        (
            &["weáther", "python3", "tools/x.py"][..],
            "ede40e215032e737a7c995a36c08b3b96aa92f37d6e1e14a7a7e63f9443da571",
        ),
        (
            &["weáther", "https", "api.example.com", "443"][..],
            "6ee15aec5db2c5c9bf9e579c5e1686969a4dc1e691d1b6c508ed6eafbf679da1",
        ),
    ] {
        assert_eq!(launch_digest(parts).unwrap(), expected);
    }
}

fn normal() -> Value {
    serde_json::from_str(vectors()["vectors"][0]["request_json"].as_str().unwrap()).unwrap()
}

fn rejected(value: &Value) {
    assert_eq!(
        compose(&serde_json::to_vec(value).unwrap()),
        Err(INVALID.to_owned())
    );
}

#[test]
fn rejects_raw_manifest_fields_and_unsafe_projected_surfaces() {
    for key in [
        "args",
        "headers",
        "findings",
        "credentials",
        "raw_manifest",
        "check_report",
    ] {
        let mut value = normal();
        value[key] = json!({"private":"synthetic"});
        rejected(&value);
    }
    for key in ["args", "headers", "url", "cwd", "env"] {
        let mut value = normal();
        value["mcp_servers"][0][key] = json!("privateSynthetic");
        rejected(&value);
    }
    for value in [
        json!({"name":"safe","transport":"stdio","command":"ghp_synthetic","package":null,"host":null,"env_vars":[]}),
        json!({"name":"safe","transport":"stdio","command":"npx","package":"server@sk-synthetic","host":null,"env_vars":[]}),
        json!({"name":"safe","transport":"http","command":null,"package":null,"host":"api.internal","env_vars":[]}),
        json!({"name":"safe","transport":"http","command":null,"package":null,"host":"api.example.com/path","env_vars":[]}),
        json!({"name":"safe","transport":"http","command":null,"package":null,"host":"api.example.com","env_vars":["ghp_synthetic"]}),
        json!({"name":"safe","transport":"stdio","command":"node","package":"server@1","host":null,"env_vars":[]}),
    ] {
        let mut request = normal();
        request["mcp_servers"] = json!([value]);
        rejected(&request);
    }
}

#[test]
fn rejects_noncanonical_weights_and_malformed_numbers() {
    let mut value: Value =
        serde_json::from_str(vectors()["vectors"][1]["request_json"].as_str().unwrap()).unwrap();
    value["score_dimensions"]["runtimeBehavior"]["weight"] = json!(16);
    rejected(&value);
    for (field, val) in [
        ("score", json!(101)),
        ("findings_total", json!(true)),
        ("check_errors", json!(1.5)),
        ("skills", json!(-1)),
        ("workflow_run_id", json!("run-1")),
        ("commit_sha", json!("ABC")),
        ("visibility", json!("unlisted")),
    ] {
        let mut value = normal();
        value[field] = val;
        rejected(&value);
    }
}

#[test]
fn rejects_duplicate_and_unknown_nested_fields() {
    let raw = vectors()["vectors"][0]["request_json"]
        .as_str()
        .unwrap()
        .replace("\"score\":96", "\"score\":96,\"score\":96");
    assert_eq!(compose(raw.as_bytes()), Err(INVALID.to_owned()));
    let mut value = normal();
    let server = value["mcp_servers"][0].clone();
    value["mcp_servers"] = json!(vec![server; 51]);
    rejected(&value);
}

#[test]
fn rejects_number_sentinel_objects_before_binding() {
    let value = normal();
    let raw = serde_json::to_string(&value).unwrap();
    for field in [
        "findings_total",
        "check_errors",
        "check_warnings",
        "skills",
        "commands",
        "agents",
        "score",
    ] {
        // Construct raw JSON rather than passing the private sentinel through
        // serde_json's arbitrary-precision Value deserializer.
        let original = format!("\"{field}\":{}", value[field]);
        let injected = format!("\"{field}\":{{\"$serde_json::private::Number\":\"0\"}}");
        assert!(raw.contains(&original));
        assert_eq!(
            compose(raw.replace(&original, &injected).as_bytes()),
            Err(INVALID.to_owned()),
            "{field}"
        );
    }
    let mut value = normal();
    value["sbom"] = json!({
        "format": "CycloneDX",
        "spec_version": "1.6",
        "sha256": "a".repeat(64),
        "components": 123
    });
    let raw = serde_json::to_string(&value).unwrap();
    assert_eq!(
        compose(
            raw.replace(
                "\"components\":123",
                "\"components\":{\"$serde_json::private::Number\":\"123\"}",
            )
            .as_bytes()
        ),
        Err(INVALID.to_owned()),
    );
}

#[test]
fn rejects_positional_struct_rows() {
    let mut value = normal();
    value["runtimes"] = json!([["codex", true]]);
    rejected(&value);
    let mut value = normal();
    value["mcp_servers"] = json!([["safe", "stdio", null, null, null, []]]);
    rejected(&value);
    let mut value = normal();
    value["sbom"] = json!(["CycloneDX", "1.6", "a".repeat(64), 0]);
    rejected(&value);
    let mut value: Value =
        serde_json::from_str(vectors()["vectors"][1]["request_json"].as_str().unwrap()).unwrap();
    let row = value["score_dimensions"]["runtimeBehavior"].clone();
    value["score_dimensions"]["runtimeBehavior"] =
        json!([row["score"], row["weight"], row["evidence"]]);
    rejected(&value);
}
