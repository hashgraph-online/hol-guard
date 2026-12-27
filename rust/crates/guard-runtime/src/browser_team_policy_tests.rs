use std::cell::Cell;

use serde_json::json;

use super::*;

fn fields(extra: Value) -> Map<String, Value> {
    let mut fields = json!({
        "intent": "browser.interact",
        "operation": "browser_click",
        "verb": "click",
        "profile_mode": "isolated",
        "target_origin": "https://docs.example.com",
        "target_url": "https://docs.example.com/start",
    })
    .as_object()
    .cloned()
    .unwrap();
    fields.extend(extra.as_object().cloned().unwrap());
    fields
}

fn refused(policy: &BrowserTeamPolicy, extra: Value, launch: Launch) -> Option<&'static str> {
    refusal(policy, &fields(extra), false, || launch).map(|(code, _)| code)
}

fn own() -> Value {
    json!({"profile_mode": "shared"})
}

#[test]
fn the_default_policy_steers_nothing_and_never_looks_at_the_launch() {
    let policy = BrowserTeamPolicy::default();
    let looked = Cell::new(false);
    for extra in [json!({}), own(), json!({"step_kind": "pays"})] {
        let fields = fields(extra);
        let launch = || {
            looked.set(true);
            Launch::default()
        };
        assert_eq!(refusal(&policy, &fields, true, launch), None);
        assert!(!always_asks(&policy, &fields));
        assert!(!quiet(&policy, &fields, &[]));
    }
    assert!(!looked.get());
}

#[test]
fn a_blocked_site_is_refused_with_its_subdomains_and_nothing_else() {
    let policy = BrowserTeamPolicy {
        blocked_sites: vec!["example.com".to_owned()],
        ..BrowserTeamPolicy::default()
    };
    for (address, blocked) in [
        ("https://example.com", true),
        ("https://docs.example.com", true),
        ("http://docs.example.com:8080", true),
        ("https://example.com.", true),
        ("https://notexample.com", false),
        ("https://example.com.other.test", false),
    ] {
        let extra = json!({"target_origin": address, "target_url": null});
        let code = refused(&policy, extra, Launch::default());
        assert_eq!(code.is_some(), blocked, "{address}");
        let extra = json!({"target_origin": null, "target_url": address});
        let code = refused(&policy, extra, Launch::default());
        assert_eq!(code.is_some(), blocked, "{address} as a page");
    }
    // A page Guard does not know keeps its ordinary review.
    let unknown = json!({"target_origin": null, "target_url": null});
    assert_eq!(refused(&policy, unknown, Launch::default()), None);
}

#[test]
fn the_own_browser_keys_leave_a_throwaway_browser_alone() {
    let off = BrowserTeamPolicy {
        own_browser_allowed: false,
        ..BrowserTeamPolicy::default()
    };
    let relay = BrowserTeamPolicy {
        relay_required: true,
        ..BrowserTeamPolicy::default()
    };
    let covered = Launch {
        relayed: true,
        pinned: false,
    };
    assert_eq!(refused(&off, own(), covered), Some(OWN_BROWSER.0));
    assert_eq!(refused(&off, json!({}), Launch::default()), None);
    assert_eq!(refused(&relay, own(), Launch::default()), Some(NO_RELAY.0));
    assert_eq!(refused(&relay, own(), covered), None);
    assert_eq!(refused(&relay, json!({}), Launch::default()), None);
}

#[test]
fn an_unpinned_driver_is_refused() {
    let policy = BrowserTeamPolicy {
        pinned_only: true,
        ..BrowserTeamPolicy::default()
    };
    let pinned = Launch {
        relayed: false,
        pinned: true,
    };
    assert_eq!(
        refused(&policy, json!({}), Launch::default()),
        Some(NOT_PINNED.0)
    );
    assert_eq!(refused(&policy, json!({}), pinned), None);
}

#[test]
fn every_refusal_names_the_settings() {
    for (code, line) in [
        BLOCKED_SITE,
        OWN_BROWSER,
        NO_RELAY,
        NOT_PINNED,
        TYPED_PASSWORD,
    ] {
        assert!(line.contains("Guard's browser settings"), "{code}");
    }
}

#[test]
fn a_high_stakes_step_or_a_secret_always_asks() {
    let policy = BrowserTeamPolicy {
        high_stakes_ask: true,
        ..BrowserTeamPolicy::default()
    };
    for (extra, asks) in [
        (json!({}), false),
        (json!({"step_kind": null, "secret_kind": null}), false),
        (json!({"step_kind": "pays"}), true),
        (json!({"secret_kind": "password"}), true),
    ] {
        assert_eq!(
            always_asks(&policy, &fields(extra.clone())),
            asks,
            "{extra}"
        );
    }
}

#[test]
fn a_read_list_quiets_reading_and_an_act_list_quiets_routine_steps() {
    let site = vec!["example.com".to_owned()];
    let read = BrowserTeamPolicy {
        read_sites: site.clone(),
        ..BrowserTeamPolicy::default()
    };
    let act = BrowserTeamPolicy {
        act_sites: site,
        ..BrowserTeamPolicy::default()
    };
    let (opens, acts) = (
        ["browser_navigation".to_owned()],
        ["browser_interaction".to_owned()],
    );
    let reads = json!({"intent": "browser.navigation", "verb": "navigate"});
    assert!(quiet(&read, &fields(reads.clone()), &opens));
    assert!(quiet(&act, &fields(reads.clone()), &opens));
    assert!(quiet(&act, &fields(json!({})), &acts));
    assert!(
        !quiet(&read, &fields(json!({})), &acts),
        "a click is no read"
    );
    for extra in [
        json!({"target_origin": "https://other.test"}),
        json!({"target_origin": "http://docs.example.com"}),
        json!({"target_origin": null}),
        json!({"sensitive_surface_flags": ["password_field"]}),
        json!({"step_kind": "pays"}),
        own(),
    ] {
        let mut call = reads.as_object().cloned().unwrap();
        call.extend(extra.as_object().cloned().unwrap());
        assert!(
            !quiet(&act, &fields(Value::Object(call)), &opens),
            "{extra}"
        );
    }
}

#[test]
fn only_a_password_guard_did_not_save_is_typed_by_the_agent() {
    let password = fields(json!({"operation": "browser_type", "verb": "type",
        "secret_kind": "password"}));
    let map = |value: Value| value.as_object().cloned().unwrap();
    let typed = map(json!({"element": "Password", "text": "example words"}));
    let saved = map(json!({"element": "Password", "text": "{{guard:shop-login}}"}));
    assert!(types_password(&password, &typed));
    assert!(!types_password(&password, &saved));
    assert!(
        !types_password(&fields(json!({})), &typed),
        "no password field"
    );
    let field = |name: &str, value: &str| json!({"name": name, "type": "textbox", "value": value});
    let form = |second: &str| {
        map(json!({"fields": [
            field("Password", "{{guard:shop-login}}"),
            field("Password again", second),
        ]}))
    };
    let filled = fields(json!({"operation": "browser_fill_form", "verb": "type",
        "secret_kind": "password"}));
    assert!(!types_password(&filled, &form("{{guard:shop-login}}")));
    assert!(types_password(&filled, &form("example words")));
    // Text that is no whole placeholder is typed as it stands.
    for text in [
        "{{guard:}}",
        "{{guard:shop-login}} words",
        "{{guard:shop-login",
    ] {
        let map = map(json!({"element": "Password", "text": text}));
        assert!(types_password(&password, &map), "{text}");
    }

    let policy = BrowserTeamPolicy {
        site_bound_passwords: true,
        ..BrowserTeamPolicy::default()
    };
    let code = |typed| refusal(&policy, &password, typed, Launch::default).map(|(code, _)| code);
    assert_eq!(code(true), Some(TYPED_PASSWORD.0));
    assert_eq!(code(false), None);
}

/// A form is filed under its strongest secret, and a password beside a card number still counts.
#[test]
fn a_saved_password_named_beside_a_typed_one_excuses_nothing() {
    let password = fields(json!({"secret_kind": "password"}));
    let map = |value: Value| value.as_object().cloned().unwrap();
    for typed in [
        json!({"selector": "#password", "element": "{{guard:shop-login}}", "value": "example words"}),
        json!({"selector": "{{guard:shop-login}}", "value": "example words"}),
        json!({"element": "Password", "text": "{{guard:shop-login}}", "value": "example words"}),
        json!({"element": "Password", "values": ["{{guard:shop-login}}", "example words"]}),
        json!({"fields": [{"name": "{{guard:shop-login}}", "type": "password", "value": "example words"}]}),
    ] {
        assert!(types_password(&password, &map(typed.clone())), "{typed}");
    }
    let saved = map(json!({"selector": "#password", "value": "{{guard:shop-login}}"}));
    assert!(!types_password(&password, &saved));
}

#[test]
fn a_password_in_a_mixed_form_is_still_a_typed_password() {
    for (kind, other) in [
        ("payment", "Card number"),
        ("one-time-code", "One-time code"),
    ] {
        let filled = fields(json!({"operation": "browser_fill_form", "verb": "type",
            "secret_kind": kind}));
        let form = |password: &str| {
            json!({"fields": [
                {"name": other, "type": "textbox", "value": "example digits"},
                {"name": "Password", "type": "textbox", "value": password},
            ]})
            .as_object()
            .cloned()
            .unwrap()
        };
        assert!(types_password(&filled, &form("example words")), "{kind}");
        assert!(
            !types_password(&filled, &form("{{guard:shop-login}}")),
            "{kind}"
        );
    }
}

#[test]
fn a_refusal_is_found_again_by_its_line() {
    assert_eq!(refusal_of(NOT_PINNED.1), Some(NOT_PINNED));
    assert_eq!(refusal_of(ALWAYS_ASK), None);
}
