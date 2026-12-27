use serde_json::{json, Value};

use super::dispatch;

fn rows(items: Value) -> Vec<Value> {
    let answer = dispatch(&json!({ "items": items })).expect("answer");
    answer["rows"].as_array().expect("rows").clone()
}

#[test]
fn a_listed_connector_becomes_one_row() {
    let found = rows(json!([{
        "cli_id": "local-cli.mcp-1",
        "name": "docs",
        "display_name": "Docs server",
        "surface": "mcp",
        "state": "allowed",
        "source_label": "Claude Code",
        "remote_origin": "",
        "declared_sources": ["claude", 3, "cursor"],
        "mcp_catalog": {"complete": true, "changes": {"added": [], "changed": []}},
    }]));
    assert_eq!(
        found,
        vec![json!({
            "cli_id": "local-cli.mcp-1",
            "name": "Docs server",
            "surface": "mcp",
            "state": "allowed",
            "source_label": "Claude Code",
            "remote_origin": null,
            "needs_setup": false,
            "declared_sources": ["claude", "cursor"],
        })]
    );
}

#[test]
fn an_unset_connector_is_shown_only_when_it_can_be_suggested() {
    let found = rows(json!([
        {"cli_id": "a", "name": "a", "surface": "cli", "state": "unset"},
        {"cli_id": "b", "name": "b", "surface": "cli", "state": "unset", "suggestable": true},
        {"cli_id": "c", "name": "c", "surface": "skill", "state": "unset", "suggestable": true},
        {"cli_id": "d", "name": "d", "surface": "skill"},
    ]));
    let ids: Vec<_> = found.iter().map(|row| row["cli_id"].clone()).collect();
    assert_eq!(ids, vec![json!("b"), json!("d")]);
    assert_eq!(found[0]["needs_setup"], json!(true));
    assert_eq!(found[1]["state"], json!("unset"));
    assert_eq!(found[1]["needs_setup"], json!(false));
}

#[test]
fn a_changed_or_incomplete_catalog_needs_setup() {
    let item = |catalog: Value| json!({"cli_id": "x", "name": "x", "surface": "mcp", "state": "allowed", "mcp_catalog": catalog});
    let needs = |catalog: Value| rows(json!([item(catalog)]))[0]["needs_setup"].clone();
    assert_eq!(needs(json!({"stale": true})), json!(true));
    assert_eq!(needs(json!({"complete": false})), json!(true));
    assert_eq!(needs(json!({"changes": {"added": ["t"]}})), json!(true));
    assert_eq!(needs(json!({"changes": {"changed": 1}})), json!(true));
    assert_eq!(
        needs(json!({"changes": {"added": "", "changed": {}}})),
        json!(false)
    );
    assert_eq!(needs(json!({"stale": "yes", "complete": 0})), json!(false));
    assert_eq!(needs(json!(["not", "a", "catalog"])), json!(false));
    let stale =
        json!([{"cli_id": "x", "name": "x", "surface": "cli", "state": "allowed", "stale": true}]);
    assert_eq!(rows(stale)[0]["needs_setup"], json!(true));
}

#[test]
fn a_connector_without_text_identity_has_no_row() {
    let found = rows(json!([
        {"name": "x", "surface": "mcp", "state": "allowed"},
        {"cli_id": "y", "display_name": 5, "name": "y", "surface": "mcp", "state": "allowed"},
        {"cli_id": "z", "display_name": "", "name": "zed", "surface": "mcp", "state": 7},
    ]));
    assert_eq!(found.len(), 1);
    assert_eq!(found[0]["name"], json!("zed"));
    assert_eq!(found[0]["state"], json!("unset"));
}

#[test]
fn a_malformed_request_is_refused() {
    assert!(dispatch(&json!([])).is_err());
    assert!(dispatch(&json!({})).is_err());
    assert!(dispatch(&json!({"items": {}})).is_err());
    assert!(dispatch(&json!({"items": [1]})).is_err());
    assert!(dispatch(&json!({"items": [], "extra": 1})).is_err());
}

#[test]
fn mcp_report_uses_protect_filter_and_persists_public_order_and_urls() {
    let report = super::mcp_report(&json!({
        "generated_at": "2030-01-01T00:00:00Z",
        "dashboard_url": "http://127.0.0.1:4781///",
        "items": [
            {"cli_id":"z", "name":"ALPHA", "state":"allowed", "surface":"mcp"},
            {"cli_id":"mcp/é?/", "name":"Zulu", "state":"allowed", "surface":"mcp",
             "mcp_catalog":{"changes":{"added":true}}, "source_label":"sample configuration",
             "remote_origin":"https://mcp.example.test/echo", "declared_sources":["codex:remote"]},
            {"cli_id":"a", "name":"alpha", "state":"allowed", "surface":"mcp"},
            {"cli_id":"blocked", "name":"Other", "state":"blocked", "surface":"mcp"},
            {"cli_id":"hidden", "name":"Hidden", "state":"unset", "surface":"mcp", "suggestable":false},
            {"cli_id":"future", "name":"Unknown state", "state":"future", "surface":"mcp"},
            {"cli_id":"shell", "name":"Shell", "state":"allowed", "surface":"cli"}
        ]
    })).unwrap();
    assert_eq!(report["kind"], "mcp");
    assert_eq!(report["count"], 4);
    assert_eq!(
        report["counts"],
        json!({"needs_setup":1,"allowed":2,"blocked":1})
    );
    assert_eq!(report["protect_url"], "http://127.0.0.1:4781/extensions");
    let items = report["items"].as_array().unwrap();
    assert_eq!(
        items
            .iter()
            .map(|row| row["cli_id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["mcp/é?/", "a", "z", "blocked"]
    );
    assert_eq!(
        items[0],
        json!({
            "cli_id":"mcp/é?/", "name":"Zulu", "status":"needs_setup", "source_label":"sample configuration",
            "remote_origin":"https://mcp.example.test/echo", "declared_sources":["codex:remote"],
            "setup_url":"http://127.0.0.1:4781/extensions/local-cli/mcp%2F%C3%A9%3F%2F",
        })
    );
}

#[test]
fn mcp_report_does_not_make_links_when_the_dashboard_is_not_running() {
    let report = super::mcp_report(&json!({
        "generated_at":"now", "dashboard_url":null, "items":[
            {"cli_id":"local-cli.example", "name":"Example", "surface":"mcp", "state":"allowed"}
        ]
    }))
    .unwrap();
    assert_eq!(report["protect_url"], Value::Null);
    assert_eq!(report["items"][0]["setup_url"], Value::Null);
    assert!(super::mcp_report(&json!({"generated_at":"now","items":[]})).is_err());
}

#[test]
fn mcp_report_reserves_link_bytes_before_constructing_rows() {
    let request = json!({
        "generated_at": "now",
        "dashboard_url": "http://127.0.0.1:4781/",
        "items": [
            {"cli_id":"example/A", "name":"Example", "surface":"mcp", "state":"allowed"},
            {"cli_id":"example/é", "name":"Other", "surface":"mcp", "state":"blocked"},
            {"cli_id":"ignored", "name":"Shell", "surface":"cli", "state":"allowed"}
        ]
    });
    let report = super::mcp_report(&request).unwrap();
    let bytes = report["protect_url"].as_str().unwrap().len()
        + report["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["setup_url"].as_str().unwrap().len())
            .sum::<usize>();
    assert_eq!(
        super::mcp_report_with_link_budget(&request, bytes - 1),
        Err(crate::runner_authority_op::ERR_RESPONSE_TOO_LARGE),
    );
    assert_eq!(
        super::mcp_report_with_link_budget(&request, bytes).unwrap(),
        report,
    );
}
