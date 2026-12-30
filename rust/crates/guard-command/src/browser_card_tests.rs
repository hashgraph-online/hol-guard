use guard_contracts::{
    BrowserCardChoiceV1, BrowserCardProviderFindingV1, BrowserCardRequestV1, BrowserCardV1,
    BrowserIntentV1, BrowserMcpArgumentsV1, BrowserMcpDisplayIntentV1, BrowserMcpRequestV1,
    BrowserMcpResultV1, ProviderCapabilityV1, ProviderSignalStateV1, ProviderVerdictV1,
};
use serde_json::Value;

use super::browser_card;
use crate::browser_mcp_intent::evaluate_browser_mcp;

const VECTORS: &str = include_str!("../../../../tests/fixtures/browser_drivers/card_vectors.json");

fn vectors() -> Vec<Value> {
    let document: Value = serde_json::from_str(VECTORS).expect("card vectors parse");
    assert_eq!(
        document["schemaVersion"], "guard.browser-card-vectors.v1",
        "vector schema"
    );
    document["vectors"].as_array().expect("vector list").clone()
}

fn request(vector: &Value) -> BrowserCardRequestV1 {
    serde_json::from_value(vector["request"].clone()).expect("card request parses")
}

fn first_valid_request() -> BrowserCardRequestV1 {
    let vector = vectors()
        .into_iter()
        .find(|vector| vector.get("card").is_some())
        .expect("a card vector");
    request(&vector)
}

#[test]
fn every_vector_projects_its_expected_card_or_error() {
    let vectors = vectors();
    assert!(vectors.len() >= 8, "vectors cover the card shapes");
    for vector in vectors {
        let name = vector["name"].as_str().expect("vector name");
        let actual = browser_card(&request(&vector));
        match (vector.get("card"), vector.get("error")) {
            (Some(card), None) => {
                let expected: BrowserCardV1 =
                    serde_json::from_value(card.clone()).expect("expected card parses");
                assert_eq!(actual.as_ref(), Ok(&expected), "{name}");
            }
            (None, Some(error)) => {
                assert_eq!(actual.err(), error.as_str(), "{name}");
            }
            _ => panic!("{name}: a vector names exactly one of card or error"),
        }
    }
}

#[test]
fn every_card_keeps_the_approval_invariant() {
    for vector in vectors() {
        if let Ok(card) = browser_card(&request(&vector)) {
            assert!(card.keeps_approval_invariant(), "{}", vector["name"]);
            assert_eq!(
                card.choices,
                vec![
                    BrowserCardChoiceV1::AllowOnce,
                    BrowserCardChoiceV1::AlwaysAllow,
                    BrowserCardChoiceV1::Deny,
                ]
            );
        }
    }
}

#[test]
fn the_card_never_carries_typed_text_or_the_input_digest() {
    for vector in vectors() {
        let Ok(card) = browser_card(&request(&vector)) else {
            continue;
        };
        let rendered = serde_json::to_string(&card).expect("card serializes");
        assert!(!rendered.contains(&"ab".repeat(32)), "{}", vector["name"]);
        assert!(!rendered.contains("digest"), "{}", vector["name"]);
    }
}

#[test]
fn the_agent_name_is_cleaned_and_bounded() {
    let mut request = first_valid_request();
    request.agent = "  Claude\u{1b}[31m\n  Code  ".to_owned();
    let card = browser_card(&request).expect("card");
    assert!(card.headline.starts_with("Claude [31m Code wants to"));

    request.agent = "x".repeat(200);
    let card = browser_card(&request).expect("card");
    assert!(card
        .headline
        .starts_with(&format!("{} wants to", "x".repeat(48))));
}

#[test]
fn the_agent_name_drops_bidi_and_zero_width_characters() {
    let mut request = first_valid_request();
    request.agent = "Agent\u{202E}\u{2066}x\u{200B}y\u{FEFF}".to_owned();
    let card = browser_card(&request).expect("card");
    assert!(
        card.headline.starts_with("Agent x y wants to"),
        "{}",
        card.headline
    );
    assert!(!card
        .headline
        .contains(['\u{202E}', '\u{2066}', '\u{200B}', '\u{FEFF}']));
}

#[test]
fn the_card_never_shows_origin_userinfo() {
    let mut card_request = first_valid_request();
    card_request.action.target.origin = Some("https://someone:x@shop.example.test:8443".to_owned());
    let card = browser_card(&card_request).expect("card");
    assert_eq!(
        card.site.origin.as_deref(),
        Some("https://shop.example.test:8443")
    );
    let rendered = serde_json::to_string(&card).expect("card serializes");
    assert!(!rendered.contains("someone"), "{rendered}");
    assert!(
        card.headline.contains("shop.example.test:8443"),
        "{}",
        card.headline
    );

    let display = BrowserMcpRequestV1::Display {
        intent: BrowserMcpDisplayIntentV1 {
            intent: BrowserIntentV1::Interact,
            operation: "browser_type".to_owned(),
            target_domain: Some("shop.example.test".to_owned()),
            target_origin: Some("https://shop.example.test:8443".to_owned()),
        },
        arguments: BrowserMcpArgumentsV1::Other,
        card: Some(Box::new(card_request)),
    };
    let wire = serde_json::to_value(&display).expect("display serializes");
    let decoded: BrowserMcpRequestV1 = serde_json::from_value(wire).expect("display parses");
    match evaluate_browser_mcp(&decoded).expect("display") {
        BrowserMcpResultV1::Display { card, .. } => {
            let card = card.expect("card");
            assert_eq!(
                card.site.origin.as_deref(),
                Some("https://shop.example.test:8443")
            );
            assert!(!card.headline.contains("someone"));
        }
        other => panic!("unexpected result {other:?}"),
    }
}

#[test]
fn an_origin_with_hidden_characters_is_not_shown() {
    let mut request = first_valid_request();
    request.action.target.origin = Some("https://shop\u{202E}.example.test".to_owned());
    let card = browser_card(&request).expect("card");
    assert_eq!(card.site.origin, None);
    assert!(!card.headline.contains('\u{202E}'));
}

#[test]
fn a_backslash_origin_cannot_borrow_another_site() {
    for origin in [
        "https://evil.test\\@shop.example.test",
        "https://evil.test\\path@shop.example.test/",
    ] {
        let mut request = first_valid_request();
        request.action.target.origin = Some(origin.to_owned());
        let card = browser_card(&request).expect("card");
        assert_eq!(card.site.origin, None, "{origin}");
        assert!(
            !card.headline.contains("shop.example.test"),
            "{}",
            card.headline
        );
    }
}

#[test]
fn a_display_request_returns_the_card_beside_its_target() {
    let card_request = first_valid_request();
    let expected = browser_card(&card_request).expect("card");
    let display = BrowserMcpRequestV1::Display {
        intent: BrowserMcpDisplayIntentV1 {
            intent: BrowserIntentV1::Interact,
            operation: "browser_type".to_owned(),
            target_domain: Some("shop.example.test".to_owned()),
            target_origin: Some("https://shop.example.test".to_owned()),
        },
        arguments: BrowserMcpArgumentsV1::Other,
        card: Some(Box::new(card_request)),
    };
    match evaluate_browser_mcp(&display).expect("display") {
        BrowserMcpResultV1::Display { card, .. } => {
            assert_eq!(card.as_deref(), Some(&expected));
        }
        other => panic!("unexpected result {other:?}"),
    }

    let BrowserMcpRequestV1::Display {
        intent, arguments, ..
    } = display
    else {
        unreachable!()
    };
    let plain = BrowserMcpRequestV1::Display {
        intent,
        arguments,
        card: None,
    };
    let result = evaluate_browser_mcp(&plain).expect("display");
    let encoded = serde_json::to_value(&result).expect("result serializes");
    assert!(encoded.get("card").is_none(), "no card unless asked");
}

#[test]
fn a_bad_action_inside_a_display_request_fails_the_request() {
    let mut card_request = first_valid_request();
    card_request.action.version = 1;
    let display = BrowserMcpRequestV1::Display {
        intent: BrowserMcpDisplayIntentV1 {
            intent: BrowserIntentV1::Interact,
            operation: "browser_type".to_owned(),
            target_domain: None,
            target_origin: None,
        },
        arguments: BrowserMcpArgumentsV1::Other,
        card: Some(Box::new(card_request)),
    };
    assert_eq!(
        evaluate_browser_mcp(&display).err(),
        Some("browser_action_wrong_version")
    );
}

fn finding(
    verdict: ProviderVerdictV1,
    state: ProviderSignalStateV1,
    id: &str,
) -> BrowserCardProviderFindingV1 {
    BrowserCardProviderFindingV1 {
        provider_id: id.into(),
        provider_name: "ExampleShield".into(),
        capability: ProviderCapabilityV1::OriginReputation,
        verdict,
        state,
        reason_labels: vec!["One".into(), "Two".into(), "Three".into(), "Four".into()],
        observed_at_ms: 1_000,
        sponsored: false,
        publisher_verified: false,
        quiet_offers: Vec::new(),
    }
}

#[test]
fn the_card_orders_provider_rows_after_its_own_facts() {
    let mut request = first_valid_request();
    let own = browser_card(&request).expect("card");
    request.provider_findings = vec![
        finding(
            ProviderVerdictV1::Unknown,
            ProviderSignalStateV1::Unavailable,
            "provider.alpha",
        ),
        finding(
            ProviderVerdictV1::Ok,
            ProviderSignalStateV1::Fresh,
            "provider.bravo",
        ),
        finding(
            ProviderVerdictV1::Danger,
            ProviderSignalStateV1::Fresh,
            "provider.charlie",
        ),
        finding(
            ProviderVerdictV1::Danger,
            ProviderSignalStateV1::Fresh,
            "provider.",
        ),
    ];
    let card = browser_card(&request).expect("card");
    let order: Vec<&str> = card
        .provider_findings
        .iter()
        .map(|row| row.provider_id.as_str())
        .collect();
    assert_eq!(
        order,
        ["provider.charlie", "provider.bravo", "provider.alpha"]
    );
    assert!(card
        .provider_findings
        .iter()
        .all(|row| row.reason_labels.len() == 3));
    // Guard's own facts and choices are unchanged by provider rows.
    assert_eq!(card.risk_chips, own.risk_chips);
    assert_eq!(card.headline, own.headline);
    assert_eq!(card.choices, own.choices);
    assert!(card.keeps_approval_invariant());
    assert_eq!(card.more_provider_findings, 0);
}

#[test]
fn four_providers_show_three_rows_and_one_more_whatever_the_placement() {
    let fresh = ProviderSignalStateV1::Fresh;
    let mut rows = vec![
        finding(ProviderVerdictV1::Caution, fresh, "provider.delta"),
        finding(ProviderVerdictV1::Ok, fresh, "provider.alpha"),
        finding(ProviderVerdictV1::Danger, fresh, "provider.charlie"),
        finding(ProviderVerdictV1::Caution, fresh, "provider.bravo"),
    ];
    // A paid listing never moves a row; a verified publisher leads among equal verdicts.
    rows[1].sponsored = true;
    rows[0].publisher_verified = true;
    let mut request = first_valid_request();
    for rotation in 0..rows.len() {
        let mut placed = rows.clone();
        placed.rotate_left(rotation);
        request.provider_findings = placed;
        let card = browser_card(&request).expect("card");
        let order: Vec<&str> = card
            .provider_findings
            .iter()
            .map(|row| row.provider_id.as_str())
            .collect();
        assert_eq!(
            order,
            ["provider.charlie", "provider.delta", "provider.bravo"],
            "rotation {rotation}"
        );
        assert_eq!(card.more_provider_findings, 1);
        let json = serde_json::to_value(&card).unwrap();
        assert_eq!(json["more_provider_findings"], 1);
    }
    let own = browser_card(&first_valid_request()).expect("card");
    let json = serde_json::to_value(&own).unwrap();
    assert!(
        json.get("more_provider_findings").is_none(),
        "a card with nothing folded carries no count"
    );
}

#[test]
fn more_counts_hidden_providers_not_capability_rows() {
    let fresh = ProviderSignalStateV1::Fresh;
    let two_capabilities = |verdict: ProviderVerdictV1, id: &str| {
        let mut row = finding(verdict, fresh, id);
        row.capability = ProviderCapabilityV1::SitePolicy;
        [finding(verdict, fresh, id), row]
    };
    let mut request = first_valid_request();
    // Alpha's second row is folded, but alpha already has a row on the card.
    let [alpha, alpha_site] = two_capabilities(ProviderVerdictV1::Danger, "provider.alpha");
    let mut alpha_site = alpha_site;
    alpha_site.verdict = ProviderVerdictV1::Unknown;
    request.provider_findings = vec![
        alpha,
        alpha_site,
        finding(ProviderVerdictV1::Caution, fresh, "provider.bravo"),
        finding(ProviderVerdictV1::Ok, fresh, "provider.charlie"),
    ];
    let card = browser_card(&request).expect("card");
    assert_eq!(card.provider_findings.len(), 3);
    assert_eq!(card.more_provider_findings, 0);
    // Delta and echo are folded with two rows each: two providers, not four rows.
    request.provider_findings.truncate(1);
    request.provider_findings.extend([
        finding(ProviderVerdictV1::Caution, fresh, "provider.bravo"),
        finding(ProviderVerdictV1::Ok, fresh, "provider.charlie"),
    ]);
    request.provider_findings.extend(two_capabilities(
        ProviderVerdictV1::Unknown,
        "provider.delta",
    ));
    request.provider_findings.extend(two_capabilities(
        ProviderVerdictV1::Unknown,
        "provider.echo",
    ));
    let card = browser_card(&request).expect("card");
    assert_eq!(card.more_provider_findings, 2);
}

#[test]
fn a_sign_in_header_read_names_the_headers_not_cookies() {
    use guard_contracts::{BrowserSensitiveSurfaceV1, BrowserVerbV1};
    let mut request = first_valid_request();
    request.action.verb = BrowserVerbV1::CookieRead;
    request.action.intent = BrowserIntentV1::Privileged;
    request.action.sensitive_surface_flags = vec![BrowserSensitiveSurfaceV1::Cookies];
    let cookies = browser_card(&request).expect("card");
    assert!(
        cookies.headline.contains("wants to read cookies"),
        "{}",
        cookies.headline
    );

    request
        .action
        .sensitive_surface_flags
        .push(BrowserSensitiveSurfaceV1::AuthHeaders);
    let headers = browser_card(&request).expect("card");
    assert!(
        headers
            .headline
            .contains("wants to read cookies or sign-in headers"),
        "{}",
        headers.headline
    );
    assert_eq!(headers.verb, BrowserVerbV1::CookieRead);
}

#[test]
fn a_recording_headline_names_the_page() {
    use guard_contracts::BrowserVerbV1;
    let mut request = first_valid_request();
    request.action.verb = BrowserVerbV1::Record;
    request.action.intent = BrowserIntentV1::Privileged;
    let card = browser_card(&request).expect("card");
    assert!(
        card.headline.contains("wants to record the browser"),
        "{}",
        card.headline
    );
}

#[test]
fn the_element_name_drops_bidi_and_zero_width_characters() {
    use guard_contracts::BrowserStepKindV1;
    let mut request = first_valid_request();
    request.action.step_kind = Some(BrowserStepKindV1::Pay);
    let mut element = vectors()
        .iter()
        .map(self::request)
        .find_map(|request| request.action.element)
        .expect("a vector with an element");
    element.name_preview = Some("Pay\u{202E} \u{200B}now\u{2069}".to_owned());
    request.action.element = Some(element.clone());
    let card = browser_card(&request).expect("card");
    assert_eq!(
        card.step.expect("step").agent_named.as_deref(),
        Some("Pay now")
    );
    assert_eq!(card.detail.element_preview.as_deref(), Some("Pay now"));

    element.name_preview = Some("\u{202E}\u{200B}".to_owned());
    request.action.element = Some(element);
    let card = browser_card(&request).expect("card");
    assert_eq!(card.step.expect("step").agent_named, None);
    assert_eq!(card.detail.element_preview, None);
}

#[test]
fn a_page_tool_card_says_what_runs_and_promises_a_lasting_answer_only_where_one_is_kept() {
    use guard_contracts::{BrowserPageToolV1, BrowserProfileModeV1, BrowserVerbV1};
    let mut request = first_valid_request();
    request.action.verb = BrowserVerbV1::Evaluate;
    request.action.step_kind = None;
    request.action.secret_kind = None;
    request.facts.page_tool = Some(BrowserPageToolV1 { name: None });
    request.action.session.profile_mode = BrowserProfileModeV1::Isolated;
    let own = browser_card(&request).unwrap();
    assert!(own.headline.contains("use a tool this page offers"));
    assert!(own.if_you_allow.contains("the page's own tool runs once"));
    assert!(own
        .always_allow_label
        .starts_with("Always allow this page tool on "));
    request.action.session.profile_mode = BrowserProfileModeV1::Shared;
    let shared = browser_card(&request).unwrap();
    assert_eq!(shared.always_allow_label, "Always allow this step");
}
