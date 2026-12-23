//! `guard.extensions.discovery.v2`: browser and provider placements render,
//! a well-formed unknown namespace is dropped instead of failing the
//! snapshot, and the v1 contract keeps its command and MCP namespaces.

use super::discovery_placement_op_tests::{
    base_snapshot, outcome, projection_body, request, run, NOW_MS,
};
use super::*;

const SNAPSHOT_INVALID: (&str, Option<&str>) = ("error", Some("discovery_snapshot_invalid"));

fn placement(index: usize, extension_id: &str) -> Value {
    let mut placement = base_snapshot()["placements"][0].clone();
    placement["publicPlacementId"] = json!(format!("11111111-1111-4111-8111-{index:012}"));
    placement["extensionId"] = json!(extension_id);
    placement["slotIndex"] = json!(index % 4);
    placement
}

fn v2_snapshot(extension_ids: &[&str]) -> Value {
    let mut snapshot = base_snapshot();
    snapshot["schemaVersion"] = json!(DISCOVERY_SNAPSHOT_SCHEMA_V2);
    let placements: Vec<Value> = extension_ids
        .iter()
        .enumerate()
        .map(|(index, id)| placement(index, id))
        .collect();
    snapshot["placements"] = json!(placements);
    snapshot
}

fn v2_request(body: Value) -> DiscoveryPlacementProjectRequest {
    let mut request = request(body, NOW_MS);
    request.schema = DISCOVERY_PROJECT_REQUEST_SCHEMA_V2.to_owned();
    request
}

fn rendered_ids(frame: &Value) -> Vec<String> {
    projection_body(frame)["snapshot"]["placements"]
        .as_array()
        .expect("placements")
        .iter()
        .map(|placement| placement["extensionId"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn v2_renders_browser_and_provider_placements() {
    let ids = [
        "command.example-tool",
        "mcp.example-server",
        "browser.example-driver",
        "provider.example-signals",
    ];
    let frame = run(v2_request(v2_snapshot(&ids)));
    assert_eq!(outcome(&frame), ("ok", None));
    assert_eq!(rendered_ids(&frame), ids);
    let projection = projection_body(&frame);
    assert_eq!(
        projection["snapshot"]["schemaVersion"],
        json!(DISCOVERY_SNAPSHOT_SCHEMA_V2)
    );
    assert_eq!(projection["remainingLeaseMs"], json!(24_500));
}

#[test]
fn v2_drops_an_unknown_namespace_and_keeps_the_rest() {
    let mut snapshot = v2_snapshot(&[
        "browser.example-driver",
        "wallet.example-tool",
        "provider.example-signals",
    ]);
    // The dropped placement ends first; it must not shorten the lease.
    snapshot["placements"][1]["endsAt"] = json!("2026-10-13T12:00:05.000Z");
    let frame = run(v2_request(snapshot));
    assert_eq!(outcome(&frame), ("ok", None));
    assert_eq!(
        rendered_ids(&frame),
        ["browser.example-driver", "provider.example-signals"]
    );
    assert_eq!(projection_body(&frame)["remainingLeaseMs"], json!(24_500));
}

#[test]
fn v2_still_validates_a_dropped_placement_in_full() {
    let mut hostile = v2_snapshot(&["browser.example-driver", "wallet.example-tool"]);
    hostile["placements"][1]["creative"]["headline"] = json!("<b>x</b>");
    assert_eq!(outcome(&run(v2_request(hostile))), SNAPSHOT_INVALID);

    let mut duplicated = v2_snapshot(&["browser.example-driver", "wallet.example-tool"]);
    duplicated["placements"][1]["publicPlacementId"] =
        duplicated["placements"][0]["publicPlacementId"].clone();
    assert_eq!(outcome(&run(v2_request(duplicated))), SNAPSHOT_INVALID);

    // Unknown namespaces still count toward the 19-placement bound.
    let names: Vec<String> = (0..20)
        .map(|index| format!("wallet.tool-{index:02}"))
        .collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    assert_eq!(
        outcome(&run(v2_request(v2_snapshot(&refs)))),
        SNAPSHOT_INVALID
    );
}

#[test]
fn v2_fails_the_snapshot_on_a_malformed_extension_id() {
    for malformed in [
        "Browser.example-driver",
        "browser.",
        "browser.ab",
        "browser.Example",
        "nonamespace",
        "1wallet.example-tool",
        ".example-tool",
        "wallet_x.example-tool",
    ] {
        let snapshot = v2_snapshot(&["provider.example-signals", malformed]);
        assert_eq!(
            outcome(&run(v2_request(snapshot))),
            SNAPSHOT_INVALID,
            "{malformed}"
        );
    }
}

#[test]
fn v1_keeps_command_and_mcp_only() {
    for namespace in ["browser", "provider", "wallet"] {
        let mut snapshot = base_snapshot();
        snapshot["placements"][0]["extensionId"] = json!(format!("{namespace}.example-tool"));
        assert_eq!(outcome(&run(request(snapshot, NOW_MS))), SNAPSHOT_INVALID);
    }
    let mut mcp = base_snapshot();
    mcp["placements"][0]["extensionId"] = json!("mcp.example-server");
    assert_eq!(outcome(&run(request(mcp, NOW_MS))), ("ok", None));
}

#[test]
fn each_request_schema_reads_only_its_own_snapshot_schema() {
    let v2_body = v2_snapshot(&["command.example-tool"]);
    assert_eq!(outcome(&run(request(v2_body, NOW_MS))), SNAPSHOT_INVALID);
    assert_eq!(outcome(&run(v2_request(base_snapshot()))), SNAPSHOT_INVALID);

    let mut unknown = request(base_snapshot(), NOW_MS);
    unknown.schema = "guard-discovery-project-request.v3".to_owned();
    assert_eq!(
        outcome(&run(unknown)),
        ("error", Some("discovery_request_invalid"))
    );
}

#[test]
fn v2_keeps_the_policy_and_lease_bounds() {
    let mut blocked = v2_request(v2_snapshot(&["browser.example-driver"]));
    blocked.policy_allowed = false;
    let projection = projection_body(&run(blocked));
    assert_eq!(projection["snapshot"]["placements"], json!([]));
    assert_eq!(projection["remainingLeaseMs"], json!(0));

    let mut long_lease = v2_snapshot(&["browser.example-driver"]);
    long_lease["leaseExpiresAt"] = json!("2026-10-13T12:00:31.000Z");
    assert_eq!(outcome(&run(v2_request(long_lease))), SNAPSHOT_INVALID);
}
