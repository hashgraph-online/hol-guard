//! Signed optional report fallback after a real loopback HTTP 401.
//! The forced-refresh test seam supplies only a typed synthetic outage.

use super::{evaluate_case, VECTORS};
use base64ct::{Base64, Encoding};
use chrono::{Duration, SecondsFormat, Utc};
use guard_command::package_intent_common::build_package_request_artifact;
use guard_command::package_intent_parser::parse_package_intent;
use guard_command::supply_chain_bundle::canonical_supply_chain_bundle_payload;
use rsa::pkcs8::{EncodePublicKey, LineEnding};
use rsa::pss::BlindedSigningKey;
use rsa::signature::{RandomizedSigner, SignatureEncoding};
use rsa::traits::PublicKeyParts;
use rsa::RsaPrivateKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

fn signed_policy(checked: bool) -> Value {
    static KEY: OnceLock<RsaPrivateKey> = OnceLock::new();
    let key = KEY.get_or_init(|| RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 2048).unwrap());
    let pem = key
        .to_public_key()
        .to_public_key_pem(LineEnding::LF)
        .unwrap();
    let fixture: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../tests/fixtures/blood-checked-policy-producer-vector.v1.json"
    )))
    .unwrap();
    let mut response = fixture["response"].clone();
    let bundle = &mut response["bundle"];
    let now = Utc::now();
    bundle["workspaceId"] = json!("workspace-alpha");
    bundle["bundleVersion"] = json!(format!("{}-blood-report-fixture", now.timestamp_millis()));
    bundle["generatedAt"] =
        json!((now - Duration::seconds(1)).to_rfc3339_opts(SecondsFormat::Millis, true));
    bundle["expiresAt"] =
        json!((now + Duration::hours(1)).to_rfc3339_opts(SecondsFormat::Millis, true));
    bundle["keyId"] = json!("blood-report-fixture");
    bundle["packages"] = json!([]);
    bundle["advisories"] = json!([]);
    bundle["emergencyDenylist"] = json!([]);
    let mut report = bundle["policyRules"][0].clone();
    report["ruleId"] = json!("blood-device-report-v1");
    report["action"] = json!("ask");
    report["packageSelector"] = json!("report");
    let checked_rule = bundle["policyRules"][0].clone();
    bundle["policyRules"] = if checked {
        json!([report, checked_rule])
    } else {
        json!([report])
    };
    bundle["policyHash"] = json!(hex::encode(Sha256::digest(
        serde_json::to_vec(&bundle["policyRules"]).unwrap()
    )));
    let canonical = canonical_supply_chain_bundle_payload(bundle.as_object().unwrap());
    response["payloadHash"] = json!(hex::encode(Sha256::digest(&canonical)));
    response["verificationKeys"] = json!([{
        "keyId": "blood-report-fixture",
        "publicKeyPem": pem,
        "fingerprintSha256": hex::encode(Sha256::digest(pem.trim().as_bytes())),
        "state": "active",
        "validUntil": null
    }]);
    let salt_len = (key.n().bits() - 1).div_ceil(8) - Sha256::output_size() - 2;
    let signer = BlindedSigningKey::<Sha256>::new_with_salt_len(key.clone(), salt_len);
    let signature = signer.sign_with_rng(&mut rsa::rand_core::OsRng, &canonical);
    response["signature"] = json!(Base64::encode_string(&signature.to_bytes()));
    response
}

fn case_for(vectors: &Value, checked: bool, invalid: bool) -> Value {
    let mut case = vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "cloud_http_401_paid")
        .unwrap()
        .clone();
    case["name"] = json!("blood-optional-report-refresh");
    let intent = parse_package_intent(
        "blood pkg add github:example/lib@v1",
        None,
        None,
        None,
        None,
    )
    .unwrap();
    case["artifact"] =
        build_package_request_artifact("guard-cli", &intent, "project.json", "project").to_dict();
    let mut response = signed_policy(checked);
    let bundle = response["bundle"].clone();
    if invalid {
        response["signature"] = json!("not-a-signature");
    }
    let now = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    case["rows"]["guard_supply_chain_bundle_cache"] = json!([{
        "workspace_id": bundle["workspaceId"],
        "bundle_version": bundle["bundleVersion"],
        "key_id": bundle["keyId"],
        "tier": bundle["tier"],
        "policy_hash": bundle["policyHash"],
        "feed_snapshot_hash": bundle["feedSnapshotHash"],
        "scoring_version": bundle["scoringVersion"],
        "payload_hash": response["payloadHash"],
        "response_json": response.to_string(),
        "cached_at": now
    }]);
    let sync = case["rows"]["sync_state"].as_array_mut().unwrap();
    for (key, value) in [
        (
            "supply_chain_bundle_keyring",
            json!({
                "workspace_id": bundle["workspaceId"], "keys": response["verificationKeys"]
            }),
        ),
        (
            "supply_chain_bundle_entitlement",
            json!({
                "workspace_id": bundle["workspaceId"], "bundle_version": bundle["bundleVersion"],
                "key_id": bundle["keyId"], "tier": bundle["tier"], "policy_hash": bundle["policyHash"]
            }),
        ),
    ] {
        sync.push(json!({"state_key":key,"payload_json":value.to_string(),"updated_at":now}));
    }
    case["test_refresh_outage"] = json!(true);
    case
}

fn has_reason(payload: &Value, code: &str) -> bool {
    payload["reasons"]
        .as_array()
        .is_some_and(|reasons| reasons.iter().any(|reason| reason["code"] == code))
}

#[test]
fn signed_optional_blood_report_refresh_outage_keeps_local_protection() {
    let mut vectors: Value = serde_json::from_str(VECTORS).unwrap();
    vectors["now"] = json!(Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true));
    let case = case_for(&vectors, false, false);
    let (after, sent) = evaluate_case(&vectors, &case).unwrap();
    assert_eq!(
        sent.len(),
        1,
        "actual POST 401, then forced refresh outage without retry"
    );
    assert_eq!(
        sent[0].1["packages"],
        json!([{"direct":true,"ecosystem":"blood","namespace":"example","name":"lib","version":"v1"}])
    );
    let mut initial = case.clone();
    initial["network"] = json!({"mode":"dropped"});
    let (before, initial_sent) = evaluate_case(&vectors, &initial).unwrap();
    assert!(
        !initial_sent.is_empty(),
        "actual initial connection failure"
    );
    assert_eq!(after["decision"], before["decision"]);
    assert_eq!(after["reasons"], before["reasons"]);
    assert!(!has_reason(&after, "cloud_auth_error"));

    let checked = case_for(&vectors, true, false);
    let (held, checked_sent) = evaluate_case(&vectors, &checked).unwrap();
    assert_eq!(checked_sent.len(), 1);
    assert_eq!(held["decision"], "block");
    assert!(has_reason(&held, "blood_unchecked"));

    let invalid = case_for(&vectors, false, true);
    let (held, invalid_sent) = evaluate_case(&vectors, &invalid).unwrap();
    assert!(
        invalid_sent.is_empty(),
        "invalid signed policy cannot authorize reporting"
    );
    assert_eq!(held["decision"], "block");
    assert!(has_reason(&held, "blood_policy_unavailable"));
}
