use super::*;

use guard_egress_broker::registry_verdict::{Blocked, Decision, HoldReason, Integrity};
use serde_json::json;
use time::OffsetDateTime;

fn entry(ecosystem: &str, name: &str, version: &str, action: &str, malware: &str) -> Value {
    json!({
        "confidence": 900,
        "defaultAction": action,
        "ecosystem": ecosystem,
        "exploitLevel": "none",
        "knownExploited": false,
        "malwareState": malware,
        "name": name,
        "namespace": null,
        "normalizedSeverity": "high",
        "packageAgeState": "established",
        "purl": format!("pkg:{ecosystem}/{name}@{version}"),
        "reachability": "unknown",
        "recommendedFixVersion": null,
        "relatedAdvisoryIds": [],
        "riskScore": 900,
        "sourceIntegrityState": "verified",
        "version": version,
    })
}

/// A synthetic bundle, long expired: a high-confidence block holds
/// whatever the bundle's age, the way the hook route reads it.
fn bundle() -> Value {
    json!({
        "advisories": [],
        "bundleVersion": "1700000000000-synthetic",
        "emergencyDenylist": [{
            "ecosystem": "pypi",
            "name": "Example_Bad_Wheel",
            "namespace": null,
            "reason": "synthetic emergency deny",
            "recommendedFixVersion": null,
        }],
        "expiresAt": "2023-11-15T00:00:00.000Z",
        "feedSnapshotHash": "feed-snapshot-synthetic",
        "generatedAt": "2023-11-14T00:00:00.000Z",
        "keyId": "synthetic-key",
        "packages": [
            entry("npm", "example-evil-widget", "1.0.0", "block", "known"),
            entry("npm", "example-ordinary", "2.0.0", "warn", "none"),
            entry("pypi", "Example_Evil_Lib", "1.0.0", "block", "known"),
        ],
        "policyHash": "policy-hash-synthetic",
        "policyRules": [],
        "scoringVersion": "scf-v1",
        "sourceHashes": [],
        "tier": "premium",
        "workspaceId": "11111111-1111-4111-8111-111111111111",
    })
}

fn artifact(ecosystem: Ecosystem, name: &str, version: &str) -> Artifact {
    Artifact {
        ecosystem,
        name: name.into(),
        version: version.into(),
    }
}

#[test]
fn the_feed_refuses_what_the_bundle_blocks_and_nothing_else() {
    let feed = from_bundle(&bundle()).expect("a readable bundle is a feed");
    assert!(feed.refuses(&artifact(Ecosystem::Npm, "example-evil-widget", "1.0.0")));
    // Another version of the same package is not named by the entry.
    assert!(!feed.refuses(&artifact(Ecosystem::Npm, "example-evil-widget", "1.0.1")));
    // A warning is not a refusal: the broker's own rules decide it.
    assert!(!feed.refuses(&artifact(Ecosystem::Npm, "example-ordinary", "2.0.0")));
    // An emergency deny covers every version, under the index's own name.
    assert!(feed.refuses(&artifact(Ecosystem::PyPi, "example-bad-wheel", "0.1.0")));
    assert!(!feed.refuses(&artifact(Ecosystem::Npm, "example-bad-wheel", "0.1.0")));
}

#[test]
fn a_pypi_block_matches_the_version_the_broker_normalizes() {
    let feed = from_bundle(&bundle()).expect("a readable bundle is a feed");
    // `example_evil_lib-1.0.0-py3-none-any.whl` reaches the broker as `1`.
    assert!(feed.refuses(&artifact(Ecosystem::PyPi, "example-evil-lib", "1")));
    assert!(!feed.refuses(&artifact(Ecosystem::PyPi, "example-evil-lib", "1.0.1")));
}

#[test]
fn an_unreadable_bundle_is_no_feed() {
    assert!(from_bundle(&Value::Null).is_none());
    assert!(from_bundle(&json!({"packages": "not a list"})).is_none());
}

fn guard_home_with(bundle: Value) -> tempfile::TempDir {
    let home = tempfile::tempdir().unwrap();
    let connection = Connection::open(home.path().join("guard.db")).unwrap();
    connection
        .execute_batch(
            "create table sync_state (state_key text primary key, payload_json text not null, updated_at text not null);
             create table guard_supply_chain_bundle_cache (workspace_id text primary key, response_json text not null, cached_at text not null);
             insert into sync_state values ('oauth_local_credentials', '{\"workspace_id\":\"ws-1\"}', 'now');",
        )
        .unwrap();
    connection
        .execute(
            "insert into guard_supply_chain_bundle_cache values ('ws-1', ?1, 'now')",
            [json!({ "bundle": bundle }).to_string()],
        )
        .unwrap();
    home
}

#[test]
fn a_session_blocks_a_bundle_refusal_even_when_the_lockfile_pins_it() {
    let home = guard_home_with(bundle());
    let workspace = tempfile::tempdir().unwrap();
    let integrity = Integrity::of(b"synthetic tarball");
    let lock = json!({
        "lockfileVersion": 3,
        "packages": {
            "node_modules/example-evil-widget": {
                "version": "1.0.0",
                "integrity": integrity.sha512,
            },
        },
    });
    std::fs::write(workspace.path().join("package-lock.json"), lock.to_string()).unwrap();
    let packages = packages(home.path(), workspace.path());
    assert_eq!(packages.pinned(), 1, "the lockfile pin was read");
    let decision = packages.decide(
        "registry.example.test",
        &artifact(Ecosystem::Npm, "example-evil-widget", "1.0.0"),
        &integrity,
        OffsetDateTime::now_utc(),
    );
    assert_eq!(decision, Decision::Blocked(Blocked::Verdict));
}

#[test]
fn a_home_with_no_bundle_holds_as_before() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let packages = packages(home.path(), workspace.path());
    let decision = packages.decide(
        "registry.example.test",
        &artifact(Ecosystem::Npm, "example-evil-widget", "1.0.0"),
        &Integrity::of(b"synthetic tarball"),
        OffsetDateTime::now_utc(),
    );
    assert_eq!(decision, Decision::Held(HoldReason::Unknown));
}

#[test]
fn a_warning_written_another_way_never_hides_a_pypi_block() {
    let mut warning = entry("pypi", "example-twin", "1.0.0", "warn", "none");
    warning["riskScore"] = json!(950);
    let mut twin = bundle();
    twin["packages"] = json!([
        entry("pypi", "example-twin", "1", "block", "known"),
        warning,
    ]);
    let feed = from_bundle(&twin).expect("a readable bundle is a feed");
    assert!(feed.refuses(&artifact(Ecosystem::PyPi, "example-twin", "1")));
}

fn store_bundle(home: &Path, bundle: Value) {
    let connection = Connection::open(home.join("guard.db")).unwrap();
    connection
        .execute_batch(
            "create table if not exists sync_state (state_key text primary key, payload_json text not null, updated_at text not null);
             create table if not exists guard_supply_chain_bundle_cache (workspace_id text primary key, response_json text not null, cached_at text not null);
             insert or replace into sync_state values ('oauth_local_credentials', '{\"workspace_id\":\"ws-1\"}', 'now');",
        )
        .unwrap();
    connection
        .execute(
            "insert or replace into guard_supply_chain_bundle_cache values ('ws-1', ?1, 'now')",
            [json!({ "bundle": bundle }).to_string()],
        )
        .unwrap();
}

fn stale(live: &Live) {
    live.state.lock().unwrap().0 = None;
}

#[test]
fn an_open_feed_takes_a_bundle_cached_after_it_opened_and_keeps_it_through_a_failed_read() {
    let home = tempfile::tempdir().unwrap();
    let evil = artifact(Ecosystem::Npm, "example-evil-widget", "1.0.0");
    let live = Live::new(home.path());
    assert!(!live.refuses(&evil), "no bundle yet");
    store_bundle(home.path(), bundle());
    // Within the refresh window the last read stands.
    assert!(!live.refuses(&evil));
    stale(&live);
    assert!(live.refuses(&evil), "the newly cached bundle refuses");
    // A store that cannot be read keeps the refusals already read.
    std::fs::write(home.path().join("guard.db"), b"not a database").unwrap();
    stale(&live);
    assert!(live.refuses(&evil));
    // So does a stored bundle that does not parse.
    std::fs::remove_file(home.path().join("guard.db")).unwrap();
    store_bundle(home.path(), json!({"packages": "not a list"}));
    stale(&live);
    assert!(live.refuses(&evil));
    // A store that holds no bundle drops them.
    std::fs::remove_file(home.path().join("guard.db")).unwrap();
    stale(&live);
    assert!(!live.refuses(&evil));
}
