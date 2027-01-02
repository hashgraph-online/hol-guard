use super::*;
fn fixture(source: &str, suffix: &str) -> String {
    serde_json::to_string(&json!({
        "schema": SCHEMA, "source_base64": STANDARD.encode(source),
        "source_sha256": sha(source.as_bytes()), "path_parts": ["fixture.txt"],
        "suffix": suffix, "stem": "fixture", "declared": false, "max_matches": MAX_MATCHES,
        "python": {"state":"not_applicable"}, "python_symbolic": [],
        "lexical_text_spans": null, "tsx_code_limit": null, "workflow": []
    }))
    .unwrap()
}
#[test]
fn requested_unicode_profile_applies_to_each_file_without_leaking() {
    let source = "\u{11f02}set `danger-full-access`";
    let mut request: Value = serde_json::from_str(&fixture(source, ".md")).unwrap();
    request["path_parts"] = json!(["README.md"]);
    request["schema"] = json!(COMPLETE_SCHEMA);
    request["unicode_version"] = json!("13.0.0");
    let older = request.to_string();
    let old = project(older.as_bytes()).unwrap();
    request["unicode_version"] = json!("16.0.0");
    let newer = request.to_string();
    let new = project(newer.as_bytes()).unwrap();
    assert_eq!(old["body"]["approval"], true);
    assert_eq!(new["body"]["approval"], false);
    let batch = json!({"schema": BATCH_SCHEMA, "requests": [older, newer, older]});
    let answer = project(batch.to_string().as_bytes()).unwrap();
    assert_eq!(answer["results"][0]["body"]["approval"], true);
    assert_eq!(answer["results"][1]["body"]["approval"], false);
    assert_eq!(answer["results"][2]["body"]["approval"], true);
    assert_eq!(answer["results"][0]["schema"], COMPLETE_SCHEMA);
    request["unicode_version"] = json!("99.0.0");
    assert!(project(request.to_string().as_bytes()).is_err());
    request["schema"] = json!(SCHEMA);
    request["unicode_version"] = json!("13.0.0");
    assert!(project(request.to_string().as_bytes()).is_err());
}

#[test]
fn complete_route_derives_lexical_claims_instead_of_accepting_suppression() {
    let source = "export interface Input { readonly token: 'instance' | 'constant'; }";
    let mut request: Value = serde_json::from_str(&fixture(source, ".ts")).unwrap();
    request["schema"] = json!(COMPLETE_SCHEMA);
    request["unicode_version"] = json!("15.0.0");
    request["path_parts"] = json!(["fixture.ts"]);
    let reply = project(request.to_string().as_bytes()).unwrap();
    assert_eq!(reply["body"]["literal"], Value::Null);
    request["lexical_text_spans"] = json!([[0, source.chars().count()]]);
    assert!(project(request.to_string().as_bytes()).is_err());
}

#[test]
fn batch_binds_exact_inner_requests_and_never_returns_source_values() {
    let first = fixture("token=\"synthetic-unlisted-value\"\n", ".txt");
    let second = fixture("safe fixture\n", ".txt");
    let wire =
        serde_json::to_vec(&json!({"schema":BATCH_SCHEMA,"requests":[first,second]})).unwrap();
    let response = project(&wire).unwrap();
    assert_eq!(response["request_sha256"], sha(&wire));
    assert_eq!(
        response["results"][0]["request_sha256"],
        sha(first.as_bytes())
    );
    assert_eq!(
        response["results"][1]["request_sha256"],
        sha(second.as_bytes())
    );
    assert_eq!(response["results"][0]["body"]["literal"], 1);
    assert!(response["results"][1]["body"]["literal"].is_null());
    assert!(!response.to_string().contains("synthetic-unlisted-value"));
}
#[test]
fn lower_host_budget_blocks_incomplete_results_without_raising_native_limit() {
    let source = "token=\"your-api-token\"\n".repeat(4);
    let mut request: Value = serde_json::from_str(&fixture(&source, ".md")).unwrap();
    request["path_parts"] = json!(["README.md"]);
    request["max_matches"] = json!(2);
    let reply = project(request.to_string().as_bytes()).unwrap();
    assert_eq!(reply["body"]["literal_budget"], true);
    assert!(reply["body"]["literal"].is_null());
    let source = "TOKEN=\"$(printenv TOKEN)\"\nPASSWORD=\"$(printenv PASSWORD)\"\n";
    let mut request: Value = serde_json::from_str(&fixture(source, ".sh")).unwrap();
    request["max_matches"] = json!(1);
    let reply = project(request.to_string().as_bytes()).unwrap();
    assert_eq!(reply["body"]["runtime_budget"], true);
    assert!(reply["body"]["shell_findings"]
        .as_array()
        .unwrap()
        .is_empty());
    request["max_matches"] = json!(MAX_MATCHES + 1);
    assert!(project(request.to_string().as_bytes()).is_err());
}
#[test]
fn parsed_function_ids_and_empty_quoted_text_are_accepted() {
    let source = "import os\ndef read():\n    return os.getenv('FIXTURE_TOKEN')\nread()\n";
    let mut request: Value = serde_json::from_str(&fixture(source, ".py")).unwrap();
    request["path_parts"] = json!(["fixture.py"]);
    request["python"] = json!({
        "state": "parsed",
        "root": {"Sequence": [
            {"Import": ["os", ["os"]]},
            {"Definition": {"id": 1, "name": "read", "header": []}},
            {"Call": {"name": "read", "positional": [], "keywords": []}}
        ]},
        "functions": {"1": {
            "positional_only": [], "regular": [], "keyword_only": [],
            "used": ["os"], "parameters": [], "local_tree": [],
            "body": [{"Access": {"candidate": {"Call": {
                "function": {"Attribute": [{"Name": "os"}, "getenv"]},
                "arguments": [[3, {"Text": "FIXTURE_TOKEN"}]], "keywords": []
            }}, "children": []}}]
        }}
    });
    let reply = project(request.to_string().as_bytes()).unwrap();
    assert_eq!(reply["body"]["python_lines"], json!([3]));
    assert_eq!(reply["body"]["python_incomplete"], false);
    let function = request["python"]["functions"]["1"].clone();
    request["python"]["functions"] = json!({"01": function});
    assert!(project(request.to_string().as_bytes()).is_err());

    let mut request: Value = serde_json::from_str(&fixture("const label = \"\";", ".ts")).unwrap();
    request["path_parts"] = json!(["fixture.ts"]);
    request["lexical_text_spans"] = json!([[15, 15]]);
    let reply = project(request.to_string().as_bytes()).unwrap();
    assert!(reply["body"]["literal"].is_null());
    request["lexical_text_spans"] = json!([[16, 15]]);
    assert!(project(request.to_string().as_bytes()).is_err());
}

#[test]
fn malformed_batch_or_source_binding_refuses_entire_projection() {
    let value = fixture("fixture\n", ".txt");
    let mut bad: Value = serde_json::from_str(&value).unwrap();
    bad["source_sha256"] = json!("0".repeat(64));
    for requests in [
        vec![],
        vec![value.clone(), bad.to_string()],
        vec![value.clone(); 65],
    ] {
        let request =
            serde_json::to_vec(&json!({"schema":BATCH_SCHEMA,"requests":requests})).unwrap();
        assert!(project(&request).is_err());
    }
    let invalid = br#"{"schema":"guard.scanner-security-batch.v1","requests":[],"requests":[]}"#;
    assert!(project(invalid).is_err());
}
