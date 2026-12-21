//! Signed organization rules (GSR-T077). The fixtures are signed by a
//! throwaway administrator key that exists nowhere in the repository; the
//! public half is below.

use guard_contracts::{EffectBindingV1, EffectClassId, EffectRegistry, EffectTier, Sha256Hex};
use serde_json::json;

use super::*;
use crate::policy_bundle_keys::key_fingerprint;

const PAYLOAD_OK: &str = r#"{"workspaceId":"ws-synthetic","rules":[{"id":"rule-draft","classes":["cloud.draft.held"],"targetDigests":["1111111111111111111111111111111111111111111111111111111111111111"],"notBefore":"2026-12-01T00:00:00Z","expiresAt":"2027-01-01T00:00:00Z"},{"id":"rule-force","classes":["git.push.force"],"targetDigests":["1111111111111111111111111111111111111111111111111111111111111111"],"notBefore":"2026-12-01T00:00:00Z","expiresAt":"2027-01-01T00:00:00Z"},{"id":"rule-unknown","classes":["unknown"],"targetDigests":["1111111111111111111111111111111111111111111111111111111111111111"],"notBefore":"2026-12-01T00:00:00Z","expiresAt":"2027-01-01T00:00:00Z"},{"id":"rule-denied","classes":["git.push.known-secret"],"targetDigests":["1111111111111111111111111111111111111111111111111111111111111111"],"notBefore":"2026-12-01T00:00:00Z","expiresAt":"2027-01-01T00:00:00Z"}]}"#;
const SIGNATURE_OK: &str = "EcEzBz2/PX8AxMZvmMxLaOo91rGMX4QNfqAOXIDUdGetKxUFBo6xnNmVWeExwDD6eozjvlKv93ebFhDtKou8f1+n16c7rmQg8QQWNrpABEF3K96Kd/aKff/t5QaE/Z8pqAX7HGMBVJibVms8bFrbzgYVYljBDOJoDp67uS48xL2O1eD7gufAlDTl3uzip2SMjxikOhOFTYVhPmwjTpiL6AqeL4319amip+BLLnFSEMbMRn0t7XCmuPXLFU8/xkbbdbh4HRh5+2gjQ/00MIKtqqCoGGRHAElEd2VwDDVh4qavw/TdSVA0wgbU2fZUHEElWOg02+KRrZsCtnGRk+Ayfw==";
const PAYLOAD_EXPIRED: &str = r#"{"workspaceId":"ws-synthetic","rules":[{"id":"rule-old","classes":["cloud.draft.held"],"targetDigests":["1111111111111111111111111111111111111111111111111111111111111111"],"notBefore":"2026-12-01T00:00:00Z","expiresAt":"2026-12-10T00:00:00Z"}]}"#;
const SIGNATURE_EXPIRED: &str = "RiC6sa+eB5CWgEBrAVcOxUx5kdeG3SSu/DhMue9wQUyRM/J+ReO0q5UIsx63chv09ZsFqDK50Ygrxv9mpyB1MTtIxZS1i1Yv1PqkiJzNEAQYaye02OA5eOqlnD8JuD+dfq8uP2nYvaS8B8hCYxCOtmkj8hWwxEEY6AKdenwhaAkEpHIii/epT331Ezqv2nAhmc12dp+GuseTtByUyL3vfCILguNvRkPZRL9+QjwWH2g6N7Y1oByrZ2F2sUsnYZJgb7k6kaQBE0FaVzvYIEhf9nO7KKPN9U7tWYN9+/kCwurZH1NKw1cI4Eot3zoqCKjvxA4NPS9Fj/wWhqUn/VbVSQ==";
const PAYLOAD_FUTURE: &str = r#"{"workspaceId":"ws-synthetic","rules":[{"id":"rule-later","classes":["cloud.draft.held"],"targetDigests":["1111111111111111111111111111111111111111111111111111111111111111"],"notBefore":"2026-12-25T00:00:00Z","expiresAt":"2027-01-01T00:00:00Z"}]}"#;
const SIGNATURE_FUTURE: &str = "fmK6GRUFMz8BhvGWBxjdg3ZsAkOzgGAvXKtoxXM3KzRWZ0QzxFX9v6P+2v4pbQ5/XRvMwRLEoRkOCMUl+JinePK/9zv3e5FAzph/UagOSq4CsVICgDJ878nPFjVb/6XDNz10N3ScafOuETKOynHqRJ3NoQrPalux4NPrlehFUwL+976+GJRk9tmP/5TnsXa02Z0s3Mr5G1za2TlPKDwv1ZvZkDpE5oC0n7w4cp71dK8O2zhS2Fk0G4hw9McaiaEd/QdctH6OiKif+L/hoNLywpW3gb7885076Cj9kq/UYh6SmfcNcPdpNadHcw8r9Jv6K5+GcVy6xA6/s9KLDjXDVw==";
const PAYLOAD_OTHER_WORKSPACE: &str = r#"{"workspaceId":"ws-other","rules":[{"id":"rule-draft","classes":["cloud.draft.held"],"targetDigests":["1111111111111111111111111111111111111111111111111111111111111111"],"notBefore":"2026-12-01T00:00:00Z","expiresAt":"2027-01-01T00:00:00Z"}]}"#;
const SIGNATURE_OTHER_WORKSPACE: &str = "Gj9/UlKDsu357IFcXfkb7gYGD/3hT+SYtHiawxDaoyPXbWNpWtY2G/w9XNc4VT11L0p4FIBADPadrl5WZ3X1Z9txwtk67mfFh1kZ9BkiaGw5Kc7fFiU+yQoVZ4whIq0oAuBDUYmGgTH5xewMIOWpWtPhXN6sEINs3f7E642Phm90C/LtAKYkD6wtcwv7SrOPB1NMyfqvJEFroade/pKkyj5svvnQQJOq3f91crKtEFDBtrjlstz23ykgoIV2pVls//HBWSoDrjE1ICAKGMaOB5aebzteg1WHsOeRievNX9KEAfuH29tDIM8k737O0ElXQ5MiCqDQFrvqDTK0ByvapQ==";
const PAYLOAD_NO_TARGETS: &str = r#"{"workspaceId":"ws-synthetic","rules":[{"id":"rule-open","classes":["cloud.draft.held"],"targetDigests":[],"notBefore":"2026-12-01T00:00:00Z","expiresAt":"2027-01-01T00:00:00Z"}]}"#;
const SIGNATURE_NO_TARGETS: &str = "YOKdYdjmncCH18Z9WM9IAmuMsk8a3Dj36aYOviDlYeho1BukHJhV4HyRdrOhDFebYK4LKG08VW0BCqpAVcpJ1i/sohBL3BojI8wkJ/F84xv9MZ37V/dREjd8H0d23eZqd7uLKDYsY7cRS8hV/ykNrNXMrN0CS1WauarMQrI0jEQxSsEgQtfQQZOZ9pKpLgXrhHz/DlDOoJizCxbCz+TuMv78WTGZQhAvRI3q/mAxT+74Lj7Mn8YxquRFvYK1FMoyQZT3qcfUcUYyQwKFfQFhxFWHY51QDj6PNXmS2jSilxu6Zhx+kg2PZ29t1xc1L4TSu+Tn+JnCEd6/ZB0HLMHwHg==";
const PAYLOAD_WILDCARD: &str = r#"{"workspaceId":"ws-synthetic","rules":[{"id":"rule-wild","classes":["cloud.*"],"targetDigests":["1111111111111111111111111111111111111111111111111111111111111111"],"notBefore":"2026-12-01T00:00:00Z","expiresAt":"2027-01-01T00:00:00Z"}]}"#;
const SIGNATURE_WILDCARD: &str = "YY6cQM9xT1IYd5T5PdGVOBrg6pPJJX9/7zWzm8G2AP2Au4lplN/wL4b0C7z76iLM2cfrLppc882MY1IWodCwV117vVb3qBCZCJu48SstyhSKR+GizN9C2z+JSJHFkUIM5+IXTYDnHrngthScBwCdUOCXIYzLGOYnFuZN7ePAXH/CFK5IGvVAQ6i5tQgiMF9pNKgHE9n1rq+9c7fjFMAhDFLkQMyB2fLfWzZGl+O+6JqBgfdC7ayJQ+poJu0TlyIMUCLG13Ji2QWllqgRX8vhLrtNpnJ2XMr+cF1Ah9H6hz2Sdw3HAdL3YD3GpZBb9nZRYhe1NJArzVElynQm/Ze2cg==";
const SIGNATURE_OK_BY_OTHER_KEY: &str = "zdsypo4W2VdBmx1bxTps3Kf8DWKXt5cv9VzEoyfilNK6lnaIo31o2YbXxreD8p93I4khD4fmWOxbtkwhl16tzSiPVuXIFIzJG0rs1ZSnzT058Zsci0vUDC0yGUFjg4Fh/edVPmZ7EXTyEyHNlwL8qjilknJJAWuAsbs+P7q6L1SGuF7s3mwxT0dJzWr+WvgyGVwXjxZKZ9h44ytuHUhRPqsLSWlI1472uWfhKCR1ry4lcoM9Z+PD/yUMnGYFrHnZZlreR8MXrxDrwfJTf4bAoiw/GkRdWoo47JZbpYmg35LPLEb0J7spzrApOf0WLhTziyyQbjFdhJibY/6dmXY3sw==";
const PUBLIC_KEY_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAnHp3RbeRMVW4icfmYIZk\n8W5nwmNVegNjDTy73dvSFM4sfYQAXu91XsLV5VUHN1QT42yCjI+cF0NhVIdWu1Ac\nlVuV1P95jUqJ96LOueEnz9UfJWiQThlil3bw6O/ZzgZUM7Bj/r9mccGFiYZ4WHvI\nT5S6L0z/g0vIny1EiaKtxxh0e5HS3+EbB/dsAtZCurCeWNEaU28dnBtgJUINRdNk\nWka/f7hUx6eQfKc21gw1d+KiD7/fkOQa9Vbft2oSQmCY5QkmOFAtRQOtRoIisDlT\nFEYaAJB+UTjCkwovy10qM1UoHT0u8i8lJublup/+gH0zFKUlDOihjuduK8rs/JjP\n2QIDAQAB\n-----END PUBLIC KEY-----\n";

const KEY_ID: &str = "org-admin-1";
const WORKSPACE: &str = "ws-synthetic";
const TARGET: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const OTHER_TARGET: &str = "2222222222222222222222222222222222222222222222222222222222222222";

fn now() -> f64 {
    strict_utc_micros("2026-12-21T12:00:00Z").expect("time") as f64 / 1_000_000.0
}

fn key() -> Key {
    Key {
        key_id: KEY_ID.to_owned(),
        public_key_pem: PUBLIC_KEY_PEM.trim().to_owned(),
        fingerprint: key_fingerprint(PUBLIC_KEY_PEM),
        state: "active".to_owned(),
        purpose: KEY_PURPOSE.to_owned(),
        workspace_id: Some(WORKSPACE.to_owned()),
        valid_from: None,
        valid_until: None,
    }
}

fn document(payload: &str, signature: &str) -> Vec<u8> {
    json!({"schema": SCHEMA, "keyId": KEY_ID, "signature": signature, "payload": payload})
        .to_string()
        .into_bytes()
}

fn binding(class: &str, key: &str) -> EffectBindingV1 {
    EffectBindingV1 {
        class: EffectClassId::try_from(class.to_owned()).expect("class"),
        key: Sha256Hex::try_from(key.to_owned()).expect("key"),
        digest: Sha256Hex::try_from("3".repeat(64)).expect("digest"),
    }
}

fn decide(
    document: &[u8],
    anchored: &[Key],
    class: &str,
    key: &str,
) -> Result<RuleRelease, &'static str> {
    let tier = EffectRegistry::built_in().tier(class);
    release(
        document,
        anchored,
        EffectRegistry::built_in(),
        &binding(class, key),
        tier,
        now(),
    )
}

fn ok_document() -> Vec<u8> {
    document(PAYLOAD_OK, SIGNATURE_OK)
}

#[test]
fn a_relaxable_held_class_on_a_named_target_is_released_and_names_its_rule() {
    let released = decide(&ok_document(), &[key()], "cloud.draft.held", TARGET).expect("released");
    assert_eq!(
        released,
        RuleRelease {
            rule_id: "rule-draft".to_owned(),
            key_id: KEY_ID.to_owned()
        }
    );
}

#[test]
fn a_target_the_rule_does_not_name_stays_refused() {
    assert_eq!(
        decide(&ok_document(), &[key()], "cloud.draft.held", OTHER_TARGET),
        Err("organization_rule_no_match")
    );
}

#[test]
fn a_class_the_rule_does_not_name_stays_refused() {
    assert_eq!(
        decide(&ok_document(), &[key()], "cloud.update.held", TARGET),
        Err("organization_rule_no_match")
    );
}

#[test]
fn a_rule_never_releases_a_non_relaxable_unknown_or_denied_class_however_it_is_signed() {
    for class in [
        "git.push.force",
        "unknown",
        "git.push.known-secret",
        "message.send.held",
    ] {
        assert_eq!(
            decide(&ok_document(), &[key()], class, TARGET),
            Err("organization_rule_class_not_relaxable"),
            "{class}"
        );
    }
}

#[test]
fn a_denied_effect_is_never_released_even_for_a_relaxable_class() {
    let denied = release(
        &ok_document(),
        &[key()],
        EffectRegistry::built_in(),
        &binding("cloud.draft.held", TARGET),
        EffectTier::Denied,
        now(),
    );
    assert_eq!(denied, Err("organization_rule_class_not_relaxable"));
}

#[test]
fn a_class_held_only_by_a_local_tightening_is_not_released() {
    let tightened = release(
        &ok_document(),
        &[key()],
        EffectRegistry::built_in(),
        &binding("code-host.api.write", TARGET),
        EffectTier::HeldCrossing,
        now(),
    );
    assert_eq!(tightened, Err("organization_rule_class_not_relaxable"));
}

#[test]
fn an_altered_payload_fails_the_signature() {
    let altered = PAYLOAD_OK.replace(TARGET, OTHER_TARGET);
    assert_eq!(
        decide(
            &document(&altered, SIGNATURE_OK),
            &[key()],
            "cloud.draft.held",
            OTHER_TARGET
        ),
        Err("organization_rule_signature_invalid")
    );
}

#[test]
fn a_signature_by_another_key_is_refused() {
    let forged = document(PAYLOAD_OK, SIGNATURE_OK_BY_OTHER_KEY);
    assert_eq!(
        decide(&forged, &[key()], "cloud.draft.held", TARGET),
        Err("organization_rule_signature_invalid")
    );
}

#[test]
fn an_unsigned_or_garbled_signature_is_refused() {
    for signature in ["", "not base64!", "AAAA"] {
        assert_eq!(
            decide(
                &document(PAYLOAD_OK, signature),
                &[key()],
                "cloud.draft.held",
                TARGET
            ),
            Err("organization_rule_signature_invalid"),
            "{signature:?}"
        );
    }
}

#[test]
fn a_document_without_a_signature_is_malformed() {
    let material = json!({"schema": SCHEMA, "keyId": KEY_ID, "payload": PAYLOAD_OK});
    let mut unsigned = material;
    unsigned
        .as_object_mut()
        .expect("object")
        .remove("signature");
    assert_eq!(
        decide(
            unsigned.to_string().as_bytes(),
            &[key()],
            "cloud.draft.held",
            TARGET
        ),
        Err("organization_rule_malformed")
    );
}

#[test]
fn a_key_the_host_has_not_anchored_signs_nothing() {
    assert_eq!(
        decide(&ok_document(), &[], "cloud.draft.held", TARGET),
        Err("organization_rule_key_unanchored")
    );
    let mut renamed = key();
    renamed.key_id = "someone-else".to_owned();
    assert_eq!(
        decide(&ok_document(), &[renamed], "cloud.draft.held", TARGET),
        Err("organization_rule_key_unanchored")
    );
}

#[test]
fn a_revoked_expired_or_wrongly_scoped_key_signs_nothing() {
    let mut revoked = key();
    revoked.state = "revoked".to_owned();
    let mut lapsed = key();
    lapsed.valid_until = Some("2026-12-01T00:00:00Z".to_owned());
    let mut other_purpose = key();
    other_purpose.purpose = "unscoped".to_owned();
    for bad in [revoked, lapsed, other_purpose] {
        assert_eq!(
            decide(&ok_document(), &[bad], "cloud.draft.held", TARGET),
            Err("organization_rule_key_not_current")
        );
    }
    let mut unscoped = key();
    unscoped.workspace_id = None;
    assert_eq!(
        decide(&ok_document(), &[unscoped], "cloud.draft.held", TARGET),
        Err("organization_rule_key_unscoped")
    );
    let mut elsewhere = key();
    elsewhere.workspace_id = Some("ws-elsewhere".to_owned());
    assert_eq!(
        decide(&ok_document(), &[elsewhere], "cloud.draft.held", TARGET),
        Err("organization_rule_workspace")
    );
}

#[test]
fn a_rule_signed_for_another_workspace_is_refused() {
    assert_eq!(
        decide(
            &document(PAYLOAD_OTHER_WORKSPACE, SIGNATURE_OTHER_WORKSPACE),
            &[key()],
            "cloud.draft.held",
            TARGET
        ),
        Err("organization_rule_workspace")
    );
}

#[test]
fn an_expired_or_not_yet_valid_rule_stays_refused() {
    assert_eq!(
        decide(
            &document(PAYLOAD_EXPIRED, SIGNATURE_EXPIRED),
            &[key()],
            "cloud.draft.held",
            TARGET
        ),
        Err("organization_rule_no_match")
    );
    assert_eq!(
        decide(
            &document(PAYLOAD_FUTURE, SIGNATURE_FUTURE),
            &[key()],
            "cloud.draft.held",
            TARGET
        ),
        Err("organization_rule_no_match")
    );
}

#[test]
fn a_signed_rule_that_names_no_target_or_a_wildcard_class_is_not_a_rule() {
    assert_eq!(
        decide(
            &document(PAYLOAD_NO_TARGETS, SIGNATURE_NO_TARGETS),
            &[key()],
            "cloud.draft.held",
            TARGET
        ),
        Err("organization_rule_out_of_bounds")
    );
    assert_eq!(
        decide(
            &document(PAYLOAD_WILDCARD, SIGNATURE_WILDCARD),
            &[key()],
            "cloud.draft.held",
            TARGET
        ),
        Err("organization_rule_out_of_bounds")
    );
}

#[test]
fn a_document_that_is_not_the_schema_releases_nothing() {
    assert_eq!(
        decide(b"", &[key()], "cloud.draft.held", TARGET),
        Err("organization_rule_malformed")
    );
    assert_eq!(
        decide(b"{}", &[key()], "cloud.draft.held", TARGET),
        Err("organization_rule_malformed")
    );
    let wrong = json!({"schema": "guard.other.v1", "keyId": KEY_ID, "signature": SIGNATURE_OK, "payload": PAYLOAD_OK});
    assert_eq!(
        decide(
            wrong.to_string().as_bytes(),
            &[key()],
            "cloud.draft.held",
            TARGET
        ),
        Err("organization_rule_schema")
    );
    let oversized = vec![b' '; MAX_DOCUMENT_BYTES + 1];
    assert_eq!(
        decide(&oversized, &[key()], "cloud.draft.held", TARGET),
        Err("organization_rule_document_too_large")
    );
}

#[test]
fn the_relaxable_held_classes_are_the_three_the_table_marks() {
    let registry = EffectRegistry::built_in();
    let mut relaxable: Vec<&str> = registry
        .classes()
        .map(|class| class.id.as_str())
        .filter(|class| class_is_relaxable(registry, class))
        .collect();
    relaxable.sort_unstable();
    assert_eq!(
        relaxable,
        ["cloud.draft.held", "cloud.update.held", "mcp.tool.held"]
    );
}
