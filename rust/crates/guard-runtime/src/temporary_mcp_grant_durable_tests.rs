//! BP-T063: the durable "Always allow <verb> on <site>" grant, offered for a
//! routine verb in an own profile with a clean surface and saved with no expiry.

use serde_json::{json, Value};

use super::*;

/// `site_intent` with the verb and profile mode a durable allow binds.
fn durable_intent(verb: &str, profile: &str) -> Value {
    let mut filed = site_intent(false);
    filed["verb"] = json!(verb);
    filed["profile_mode"] = json!(profile);
    filed
}

#[test]
fn a_routine_verb_in_an_own_profile_offers_the_durable_allow() {
    let answer = dispatch(&json!({ "browser_intents": [durable_intent("click", "isolated")] }))
        .expect("answer");
    let approval = &answer["approvals"][0];
    assert_eq!(
        approval["allowed_targets"],
        json!([
            "exact",
            "category",
            "server",
            "site-verb",
            "site-category",
            "site"
        ])
    );
    assert_eq!(
        approval["allowed_durations"],
        json!(["once", "15m", "1h", "5h", "always"])
    );
    assert_eq!(approval["verb"], json!("click"));
}

#[test]
fn the_durable_allow_is_saved_without_an_expiry_under_verb_site_and_profile() {
    let answer = select_one(
        durable_intent("click", "dedicated"),
        pick("site-verb", "always"),
    );
    assert_eq!(answer["refusal"], Value::Null);
    let selection = &answer["selection"];
    assert_eq!(selection["expires_at"], Value::Null);
    assert_eq!(selection["duration"], json!("always"));
    let selector = selection["artifact_id"].as_str().expect("selector");
    let driver = "d".repeat(64);
    assert!(
        selector.starts_with(&format!("browser-grant:v2:{driver}:site:")),
        "{selector}"
    );
    assert!(
        selector.ends_with(":category:browser_interaction:verb:click:profile:dedicated"),
        "{selector}"
    );
}

#[test]
fn the_durable_allow_takes_only_its_own_duration_and_no_other_target_takes_it() {
    let filed = durable_intent("type", "isolated");
    for duration in ["once", "15m", "5h", "session"] {
        assert_eq!(
            select_one(filed.clone(), pick("site-verb", duration))["refusal"],
            json!("invalid_mcp_grant_duration"),
            "{duration}"
        );
    }
    for target in ["exact", "category", "server", "site-category", "site"] {
        assert_eq!(
            select_one(filed.clone(), pick(target, "always"))["refusal"],
            json!("invalid_mcp_grant_duration"),
            "{target}"
        );
    }
}

#[test]
fn no_durable_allow_for_a_risky_verb_another_profile_or_an_unclean_surface() {
    let shared = json!(["browser_interaction", "browser_shared_profile"]);
    let rows = [
        durable_intent("upload", "isolated"),
        durable_intent("evaluate", "isolated"),
        durable_intent("cookie_write", "dedicated"),
        durable_intent("other", "isolated"),
        durable_intent("click", "unknown"),
        durable_intent("click", "shared"),
        durable_intent("click", "remote-debugging"),
        tiered_intent(
            false,
            json!(["browser_interaction"]),
            json!({"verb": "click"}),
        ),
    ];
    for filed in rows {
        let answer = dispatch(&json!({ "browser_intents": [filed.clone()] })).expect("answer");
        let approval = &answer["approvals"][0];
        assert!(
            !approval["allowed_targets"]
                .as_array()
                .expect("targets")
                .contains(&json!("site-verb")),
            "{filed}"
        );
        assert_eq!(approval["verb"], Value::Null, "{filed}");
        assert_eq!(
            select_one(filed.clone(), pick("site-verb", "always"))["refusal"],
            json!("invalid_mcp_grant_target"),
            "{filed}"
        );
    }
    let mut password = durable_intent("click", "isolated");
    password["element"] = json!({"is_password": true});
    let mut flagged = durable_intent("click", "isolated");
    flagged["sensitive_surface_flags"] = json!(["cookies"]);
    let mut session_shared = durable_intent("click", "isolated");
    session_shared["session_ref_digest"] = json!("5".repeat(64));
    session_shared["risk_categories"] = shared;
    for filed in [password, flagged, session_shared] {
        assert_eq!(
            select_one(filed.clone(), pick("site-verb", "always"))["refusal"],
            json!("invalid_mcp_grant_target"),
            "{filed}"
        );
    }
}
