use super::{
    id, project, public_capabilities, run, COMMAND, FEATURE, ID_LIMIT, INVALID, WIRE_LIMIT,
};
use serde_json::json;

#[test]
fn python_graph_and_public_caps_vectors_match() {
    let cases: serde_json::Value = serde_json::from_str(include_str!(
        "../testdata/scanner_artifact_graph_vectors.json"
    ))
    .unwrap();
    for row in cases["vectors"].as_array().unwrap() {
        let input = serde_json::from_value(row["input"].clone()).unwrap();
        let actual = project(input).unwrap();
        assert_eq!(actual, row["expected"], "{}", row["name"]);
    }
    let caps: Vec<String> = serde_json::from_value(cases["capabilities"]["input"].clone()).unwrap();
    assert_eq!(
        serde_json::json!(public_capabilities(&caps, false)),
        cases["capabilities"]["graph"]
    );
    assert_eq!(
        serde_json::json!(public_capabilities(&caps, true)),
        cases["capabilities"]["snapshot"]
    );
    assert!(public_capabilities(&["ﬁle_paths:excluded".to_owned()], false).is_empty());
}

#[test]
fn node_bound_matches_published_python_graph() {
    let packages: Vec<_> = (0..530)
        .map(|index| {
            serde_json::json!({
                "ecosystem":"mcp","package_kind":"mcp-server",
                "manifest_relative":format!("example-{index}"),
                "root_relative":format!("example-{index}"),
                "marketplace_declared":false,"components":["mcp"],
                "declared_capabilities":[],"dependencies":[],"dependencies_incomplete":false
            })
        })
        .collect();
    let input = serde_json::from_value(
        serde_json::json!({"artifact_kind":"repository","packages":packages}),
    )
    .unwrap();
    let actual = project(input).unwrap();
    assert_eq!(actual["nodes"].as_array().unwrap().len(), 512);
    assert_eq!(actual["edges"].as_array().unwrap().len(), 511);
    assert_eq!(actual["truncated"], true);
}

#[test]
fn dependency_edges_are_bounded_without_deduplicating_scopes() {
    let package = serde_json::json!({
       "ecosystem":"mcp", "package_kind":"mcp-server","manifest_relative":"example",
       "root_relative":"example", "marketplace_declared":false,
       "components":[], "declared_capabilities":[], "dependencies_incomplete":false,
       "dependencies":[{"ecosystem":"npm","scopes":vec!["runtime";1100]}]
    });
    let input = serde_json::from_value(
        serde_json::json!({"artifact_kind":"repository","packages":[package]}),
    )
    .unwrap();
    let actual = project(input).unwrap();
    assert_eq!(actual["edges"].as_array().unwrap().len(), 1024);
    assert_eq!(actual["nodes"].as_array().unwrap().len(), 3);
    assert_eq!(actual["edges"][1023]["scope"], "runtime");
    assert_eq!(actual["truncated"], true);
}

#[test]
fn native_request_composes_graph_and_snapshot_in_one_reply() {
    assert_eq!(COMMAND, "scanner-artifact-graph");
    assert_eq!(FEATURE, "native-scanner-artifact-graph-v1");
    let input: serde_json::Value = serde_json::from_str(include_str!(
        "../testdata/scanner_artifact_graph_vectors.json"
    ))
    .unwrap();
    let fixture = &input["vectors"][1];
    let request = serde_json::json!({
        "schema": "guard.scanner-artifact-graph.v1",
        "operation": "report",
        "input": fixture["input"],
        "snapshot_labels": input["capabilities"]["input"]
    });
    let answer = run(&serde_json::to_vec(&request).unwrap()).unwrap();
    assert_eq!(answer["result"], "report");
    assert_eq!(answer["graph"], fixture["expected"]);
    assert_eq!(answer["snapshot_labels"], input["capabilities"]["snapshot"]);
}

#[test]
fn native_request_filters_present_and_prior_release_snapshots_together() {
    let request = serde_json::json!({
        "schema": "guard.scanner-artifact-graph.v1", "operation": "filter",
        "groups": [["tools:weather","ﬁle_paths:sample"],["tools:calendar"]], "snapshot": true
    });
    let answer = run(&serde_json::to_vec(&request).unwrap()).unwrap();
    assert_eq!(
        answer["groups"],
        serde_json::json!([["tools:weather"], ["tools:calendar"]])
    );
    let invalid = br#"{"schema":"guard.scanner-artifact-graph.v1","operation":"filter","groups":[],"snapshot":true,"unknown":true}"#;
    assert!(run(invalid).is_err());
    let bounded = run(&vec![b' '; 1024 * 1024 + 1]).unwrap();
    assert_eq!(bounded["result"], "input_limit");
}

#[test]
fn identity_hash_keeps_its_canonical_ascii_byte_limit() {
    // A large supplementary-plane string fits the UTF-8 command transport
    // but not the independent canonical identity-hash budget.
    let text = "😀".repeat(ID_LIMIT / 12 + 1);
    let value = json!([text]);
    assert!(serde_json::to_vec(&value).unwrap().len() < WIRE_LIMIT);
    assert_eq!(id("package", value), Err(INVALID));
    assert!(id("package", json!(["😀".repeat(128)])).is_ok());
}
