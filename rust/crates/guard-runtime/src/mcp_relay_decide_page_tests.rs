//! BP-T062: a site grant allow on a page the relay has not confirmed.

use super::*;
use crate::mcp_tool_policy_decision::{Current, Decision};
use guard_contracts::{McpToolCallArtifactV1, McpToolCallIdentityPayloadV1};
use serde_json::json;

fn request(server: &str, tool: &str, page: Option<Value>) -> McpRelayDecideRequestV1 {
    let mut request = json!({
        "guard_home": "/guard",
        "hash_workspace": "/work",
        "build": {
            "harness": "codex",
            "server_name": server,
            "tool_name": tool,
            "source_scope": "project",
            "config_path": "/work/.codex/config.toml",
            "transport": "stdio",
            "server_id": null,
            "server_fingerprint": null,
            "server_identity": null,
            "provider_catalog_hash": null,
            "tool": {"kind": "catalog", "entry": null},
        },
        "arguments": {"format": "mapping", "entries": [["ref", "e3"]]},
        "path": "/usr/bin:/bin",
        "launcher_home": "/home/user",
        "cwd": "/work",
        "catalog_state": "present",
        "params": {"name": tool, "arguments": {"ref": "e3"}},
    });
    if let Some(page) = page {
        request["browser_page"] = page;
    }
    serde_json::from_value(request).unwrap()
}

fn unconfirmed() -> Option<Value> {
    Some(json!({"url": "https://shop.example.test/cart"}))
}

fn resolved(action: GuardAction, source: &str) -> Resolved {
    Resolved {
        identity: McpToolCallIdentityPayloadV1 {
            artifact: McpToolCallArtifactV1 {
                artifact_id: "codex:project:browser_click".to_owned(),
                name: "browser_click".to_owned(),
                harness: "codex".to_owned(),
                source_scope: "project".to_owned(),
                config_path: "/work/.codex/config.toml".to_owned(),
                command: None,
                transport: Some("stdio".to_owned()),
                publisher: None,
                metadata: Map::new(),
            },
            runtime_private_metadata: Map::new(),
            artifact_hash: None,
            risk_categories: Vec::new(),
        },
        decision: Decision::plain(Current {
            action,
            source: source.to_owned(),
            signals: Vec::new(),
            summary: "clicks on the page".to_owned(),
            risk_categories: Vec::new(),
        }),
        connector_setup: None,
        mode: "enforce".to_owned(),
        redaction_level: None,
        opened: None,
        noise: None,
        live: None,
        fill: None,
        used: None,
    }
}

#[test]
fn only_an_allow_that_rests_on_an_unconfirmed_page_needs_confirming() {
    let grant = resolved(GuardAction::Allow, GRANT_SOURCE).decision;
    let paged = request("playwright", "browser_click", unconfirmed());
    assert!(needs_confirming(&paged, &grant));
    // A probed page is decided as sent.
    let confirmed = request(
        "playwright",
        "browser_click",
        Some(json!({"url": "https://shop.example.test/cart", "confirmed": true})),
    );
    assert!(!needs_confirming(&confirmed, &grant));
    // No page: the grant did not come from one.
    assert!(!needs_confirming(
        &request("playwright", "browser_click", None),
        &grant
    ));
    // A quiet step on a development page rests on the page too.
    let quiet = resolved(GuardAction::Allow, LOOPBACK_SOURCE).decision;
    assert!(needs_confirming(&paged, &quiet));
    assert!(!needs_confirming(&confirmed, &quiet));
    // An allow from anything else, or a grant that does not allow.
    let policy = resolved(GuardAction::Allow, "policy").decision;
    assert!(!needs_confirming(&paged, &policy));
    let review = resolved(GuardAction::Review, GRANT_SOURCE).decision;
    assert!(!needs_confirming(&paged, &review));
}

#[test]
fn the_unpaged_request_drops_only_the_page() {
    let paged = request("playwright", "browser_click", unconfirmed());
    let unpaged = unpaged(&paged);
    assert!(unpaged.browser_page.is_none());
    assert_eq!(unpaged.params, paged.params);
    assert_eq!(unpaged.build.tool_name, paged.build.tool_name);
}

#[test]
fn a_call_allowed_without_the_page_keeps_its_answer() {
    let paged = request("playwright", "browser_click", unconfirmed());
    assert!(matches!(
        check(&paged, resolved(GuardAction::Allow, "policy")),
        Checked::Keep
    ));
}

#[test]
fn a_driver_with_a_page_probe_is_asked_to_send_it() {
    for (server, tool, probe, arguments) in [
        (
            "playwright",
            "browser_click",
            "browser_tabs",
            json!({"action": "list"}),
        ),
        ("chrome-devtools", "click", "list_pages", json!({})),
    ] {
        let paged = request(server, tool, unconfirmed());
        let Checked::Probe(Answer::ConfirmPage {
            tool: asked,
            arguments: sent,
        }) = check(&paged, resolved(GuardAction::Review, "policy"))
        else {
            panic!("{server} declares a page probe");
        };
        assert_eq!(asked, probe, "{server}");
        assert_eq!(Value::Object(sent), arguments, "{server}");
    }
}

#[test]
fn a_driver_without_a_page_probe_is_decided_with_no_page() {
    let paged = request("example-unknown", "example_action", unconfirmed());
    let Checked::Unpaged(unpaged) = check(&paged, resolved(GuardAction::Review, "policy")) else {
        panic!("no first-party profile claims the call");
    };
    assert_eq!(unpaged.decision.action, GuardAction::Review);
}

#[test]
fn both_resolutions_read_the_page_and_only_confirmed_scripts() {
    // The package leg's second resolution reads these same facts, so a site or script answer
    // that restricts the call also restricts its forward.
    use crate::mcp_relay_decide::resolve::page_facts;
    let hash = "a".repeat(64);
    let confirmed = request(
        "playwright",
        "browser_click",
        Some(json!({
            "url": "https://shop.example.test/cart",
            "confirmed": true,
            "script_hashes": [hash],
        })),
    );
    assert_eq!(
        page_facts(&confirmed),
        (
            Some("https://shop.example.test/cart"),
            std::slice::from_ref(&hash)
        )
    );
    let unconfirmed = request("playwright", "browser_click", unconfirmed());
    assert_eq!(
        page_facts(&unconfirmed),
        (Some("https://shop.example.test/cart"), &[][..])
    );
    let unpaged = request("playwright", "browser_click", None);
    assert_eq!(page_facts(&unpaged), (None, &[][..]));
}

#[test]
fn a_grant_allow_on_a_confirmed_page_records_the_confirmation() {
    let probed = request(
        "playwright",
        "browser_click",
        Some(json!({"url": "https://shop.example.test/cart", "confirmed": true})),
    );
    let mut grant = resolved(GuardAction::Allow, GRANT_SOURCE).decision;
    mark_confirmed(&probed, &mut grant);
    assert_eq!(grant.signals, vec![CONFIRMED_SIGNAL.to_owned()]);
    // Marked once, however often it is asked.
    mark_confirmed(&probed, &mut grant);
    assert_eq!(grant.signals, vec![CONFIRMED_SIGNAL.to_owned()]);
    assert_eq!(grant.action, GuardAction::Allow);
    // Only a grant allow on a page Guard confirmed carries it.
    let reported = request("playwright", "browser_click", unconfirmed());
    let unpaged = request("playwright", "browser_click", None);
    for (paged, action, source) in [
        (&reported, GuardAction::Allow, GRANT_SOURCE),
        (&unpaged, GuardAction::Allow, GRANT_SOURCE),
        (&probed, GuardAction::Allow, "policy"),
        (&probed, GuardAction::Review, GRANT_SOURCE),
    ] {
        let mut decision = resolved(action, source).decision;
        mark_confirmed(paged, &mut decision);
        assert!(decision.signals.is_empty(), "{source} {action:?}");
        assert_eq!(decision.action, action);
    }
}

#[test]
fn a_reviewed_call_on_an_unknown_page_asks_for_the_probe() {
    for (server, tool, probe) in [
        ("browsermcp", "browser_click", "browser_snapshot"),
        ("browser-use", "browser_click", "browser_get_state"),
        (
            "browserbase",
            "browserbase_stagehand_act",
            "browserbase_stagehand_get_url",
        ),
        ("playwright", "browser_click", "browser_tabs"),
    ] {
        let mut asked = request(server, tool, None);
        asked.browser_page_probe = true;
        let review = resolved(GuardAction::Review, "policy").decision;
        let Some(Answer::ConfirmPage { tool: sent, .. }) = probe_unknown(&asked, &review) else {
            panic!("{server} declares a page probe");
        };
        assert_eq!(sent, probe, "{server}");
    }
}

#[test]
fn the_unknown_page_probe_is_asked_only_when_the_relay_offers_it() {
    let review = resolved(GuardAction::Review, "policy").decision;
    let unasked = request("browsermcp", "browser_click", None);
    assert!(probe_unknown(&unasked, &review).is_none());
    let mut paged = request("browsermcp", "browser_click", unconfirmed());
    paged.browser_page_probe = true;
    assert!(probe_unknown(&paged, &review).is_none());
    let mut offered = request("browsermcp", "browser_click", None);
    offered.browser_page_probe = true;
    for action in [GuardAction::Allow, GuardAction::Block, GuardAction::Warn] {
        let decision = resolved(action, "policy").decision;
        assert!(probe_unknown(&offered, &decision).is_none(), "{action:?}");
    }
    let mut unclaimed = request("example-unknown", "example_action", None);
    unclaimed.browser_page_probe = true;
    assert!(probe_unknown(&unclaimed, &review).is_none());
}

/// A quiet mock is decided on a page Guard read itself: one that moved to another site after the
/// driver's last answer would otherwise pass as the development server's own.
#[test]
fn a_quiet_mock_probes_an_unconfirmed_page() {
    let page =
        |confirmed: bool| Some(json!({"url": "http://127.0.0.1:4173/app", "confirmed": confirmed}));
    let mut quiet = resolved(GuardAction::Allow, LOOPBACK_SOURCE).decision;
    quiet.risk_categories = vec!["browser_privileged".to_owned()];
    let probed =
        |asked: &McpRelayDecideRequestV1, decision: &Decision| match probe_mock(asked, decision) {
            Some(Answer::ConfirmPage { tool, .. }) => Some(tool),
            _ => None,
        };
    let stale = request("playwright", "browser_route", page(false));
    assert_eq!(probed(&stale, &quiet).as_deref(), Some("browser_tabs"));
    let confirmed = request("playwright", "browser_route", page(true));
    assert_eq!(probed(&confirmed, &quiet), None);
    // The page a mock was confirmed on is not a site the user allowed.
    let mut mocked = quiet.clone();
    mark_confirmed(&confirmed, &mut mocked);
    assert!(!granted_on_confirmed(&mocked));
    let mut granted = resolved(GuardAction::Allow, GRANT_SOURCE).decision;
    mark_confirmed(&confirmed, &mut granted);
    assert!(granted_on_confirmed(&granted));
    // A saved secret's own approval shares the grant's source, and grants no site.
    let mut typed = resolved(GuardAction::Allow, GRANT_SOURCE).decision;
    typed.summary = crate::browser_fill::BOUND.to_owned();
    mark_confirmed(&confirmed, &mut typed);
    assert!(!granted_on_confirmed(&typed));
    // Any other quiet loopback action names its own address, and a review already asks.
    let mut routine = resolved(GuardAction::Allow, LOOPBACK_SOURCE).decision;
    routine.risk_categories = vec!["browser_navigation".to_owned()];
    assert_eq!(probed(&stale, &routine), None);
    let mut review = resolved(GuardAction::Review, "risk-policy").decision;
    review.risk_categories = vec!["browser_privileged".to_owned()];
    assert_eq!(probed(&stale, &review), None);
}

mod fills {
    //! BPN-T074: how the decide reads the page a saved secret is about to be typed on.

    use super::*;
    use crate::browser_secrets::tests::{FakeKeychain, SITE, VALUE};

    fn typing(home: &std::path::Path, page: Option<Value>) -> McpRelayDecideRequestV1 {
        let mut asked = request("playwright", "browser_type", page);
        asked.guard_home = home.to_string_lossy().into_owned();
        let arguments = json!({"ref": "e3", "text": "{{guard:shop-login}}"});
        asked.arguments = serde_json::from_value(json!({
            "format": "mapping",
            "entries": [["ref", "e3"], ["text", "{{guard:shop-login}}"]],
        }))
        .unwrap();
        asked.params = json!({"name": "browser_type", "arguments": arguments});
        asked.browser_fill_ready = true;
        asked
    }

    fn saved() -> tempfile::TempDir {
        saved_with(false)
    }

    fn saved_with(sign_in: bool) -> tempfile::TempDir {
        let home = tempfile::tempdir().unwrap();
        let value = zeroize::Zeroizing::new(VALUE.to_owned());
        crate::browser_secrets::add(
            home.path(),
            &FakeKeychain::default(),
            "shop-login",
            SITE,
            &value,
            sign_in,
        )
        .unwrap();
        home
    }

    fn click(
        home: &std::path::Path,
        element: &str,
        page: Option<Value>,
    ) -> McpRelayDecideRequestV1 {
        let mut asked = request("playwright", "browser_click", page);
        asked.guard_home = home.to_string_lossy().into_owned();
        asked.arguments = serde_json::from_value(json!({
            "format": "mapping",
            "entries": [["ref", "e5"], ["element", element]],
        }))
        .unwrap();
        asked.params =
            json!({"name": "browser_click", "arguments": {"ref": "e5", "element": element}});
        asked.browser_sign_in_ready = true;
        asked
    }

    #[test]
    fn the_sign_in_click_after_guards_own_fill_needs_no_card() {
        let home = saved_with(true);
        let here = || on("https://shop.example.test/login", true);
        let filled =
            |asked: &McpRelayDecideRequestV1| fill(asked).is_some_and(|fill| fill.is_quiet());
        assert!(filled(&click(home.path(), "Sign in button", here())));
        // Guard typed nothing here, so the click asks as it always did.
        let mut unfilled = click(home.path(), "Sign in button", here());
        unfilled.browser_sign_in_ready = false;
        assert_eq!(fill(&unfilled), None);
        // Another step, another site and a password that only the person signs in with ask too.
        for name in ["Delete account button", "Pay now button", "Next button"] {
            assert_eq!(fill(&click(home.path(), name, here())), None, "{name}");
        }
        let other = on("https://other.example.test/login", true);
        assert_eq!(fill(&click(home.path(), "Sign in button", other)), None);
        let asks_first = saved();
        let old = click(asks_first.path(), "Sign in button", here());
        assert_eq!(fill(&old), None);
    }

    #[test]
    fn a_sign_in_click_on_an_unconfirmed_page_is_probed_and_never_refused() {
        let home = saved_with(true);
        let stale = on("https://shop.example.test/login", false);
        let asked = click(home.path(), "Sign in button", stale);
        let standing = fill(&asked).expect("a sign-in");
        assert!(!standing.is_quiet() && standing.refusal().is_none());
        assert!(probe_fill(&asked, Some(&standing)).is_some());
        // With nothing to probe, the click only keeps its card.
        let unknown = click(home.path(), "Sign in button", None);
        let standing = fill(&unknown).expect("a sign-in");
        assert!(!standing.is_quiet() && standing.refusal().is_none());
        assert!(probe_fill(&unknown, Some(&standing)).is_none());
    }

    fn on(url: &str, confirmed: bool) -> Option<Value> {
        Some(json!({"url": url, "confirmed": confirmed}))
    }

    #[test]
    fn an_unconfirmed_page_is_probed_before_anything_is_typed() {
        let home = saved();
        let asked = typing(home.path(), on("https://shop.example.test/login", false));
        let standing = fill(&asked).expect("a fill");
        assert!(standing.needs_page());
        let Some(Answer::ConfirmPage { tool, .. }) = probe_fill(&asked, Some(&standing)) else {
            panic!("the page is probed");
        };
        assert_eq!(tool, "browser_tabs");
        // With no page and no offer to probe there is nothing to ask, so the call is refused.
        let unknown = typing(home.path(), None);
        let standing = fill(&unknown).expect("a fill");
        assert!(probe_fill(&unknown, Some(&standing)).is_none());
        assert!(standing.refusal().is_some());
    }

    #[test]
    fn a_confirmed_page_settles_the_fill_without_a_probe() {
        let home = saved();
        let here = typing(home.path(), on("https://shop.example.test/login", true));
        let standing = fill(&here).expect("a fill");
        assert!(standing.asks_first());
        assert!(probe_fill(&here, Some(&standing)).is_none());
        let other = typing(home.path(), on("https://other.example.test/login", true));
        let standing = fill(&other).expect("a fill");
        assert!(standing.refusal().is_some() && !standing.needs_page());
        assert!(probe_fill(&other, Some(&standing)).is_none());
    }

    #[test]
    fn a_browser_guard_did_not_start_is_refused_and_a_click_is_no_fill() {
        let home = saved();
        let mut foreign = typing(home.path(), on("https://shop.example.test/login", true));
        foreign.browser_fill_ready = false;
        assert!(fill(&foreign).expect("a fill").refusal().is_some());
        foreign.build.tool_name = "browser_click".to_owned();
        assert!(fill(&foreign).is_none());
        let plain = request("playwright", "browser_type", None);
        assert!(fill(&plain).is_none());
    }
}

/// The card of a review offers to allow or block the page's site, so a remembered page is read
/// again first.
#[test]
fn a_review_that_takes_its_site_from_a_remembered_page_probes_it_first() {
    let page = |confirmed: bool| {
        Some(json!({"url": "https://shop.example.test/cart", "confirmed": confirmed}))
    };
    let probed = |asked: &McpRelayDecideRequestV1, action: GuardAction| {
        let mut resolved = resolved(action, "policy");
        let identity = json!({"server_name": asked.build.server_name});
        resolved.identity.artifact.metadata = identity.as_object().unwrap().clone();
        match probe_stale(asked, &resolved) {
            Some(Answer::ConfirmPage { tool, .. }) => Some(tool),
            _ => None,
        }
    };
    let review = GuardAction::Review;
    let click = request("playwright", "browser_click", page(false));
    assert_eq!(probed(&click, review).as_deref(), Some("browser_tabs"));
    assert_eq!(probed(&click, GuardAction::Allow), None);
    // Decided again with the page the probe read, or with none.
    let confirmed = request("playwright", "browser_click", page(true));
    assert_eq!(probed(&confirmed, review), None);
    let unknown = request("playwright", "browser_click", None);
    assert_eq!(probed(&unknown, review), None);
    // A call that names its own site takes nothing from the page.
    let mut goes = request("playwright", "browser_navigate", page(false));
    goes.arguments = serde_json::from_value(
        json!({"format": "mapping", "entries": [["url", "https://docs.example.test/"]]}),
    )
    .unwrap();
    goes.params =
        json!({"name": "browser_navigate", "arguments": {"url": "https://docs.example.test/"}});
    assert_eq!(probed(&goes, review), None);
}

/// The settings raise an ask or refuse a blocked site on the page the relay remembers. The browser
/// may have moved on since, so that page is read again before either stands.
#[test]
fn the_settings_answer_on_a_remembered_page_probes_it_first() {
    let page = |confirmed: bool| {
        Some(json!({"url": "https://shop.example.test/cart", "confirmed": confirmed}))
    };
    let answered = |action: GuardAction, summary: &str| {
        let mut resolved = resolved(action, "browser-team-policy");
        resolved.decision.summary = summary.to_owned();
        let identity = json!({"server_name": "playwright"});
        resolved.identity.artifact.metadata = identity.as_object().unwrap().clone();
        resolved
    };
    let asked = answered(
        GuardAction::RequireReapproval,
        browser_team_policy::ALWAYS_ASK,
    );
    let blocked = answered(GuardAction::Block, browser_team_policy::BLOCKED_SITE.1);
    let other = answered(GuardAction::Block, browser_team_policy::NOT_PINNED.1);
    let remembered = request("playwright", "browser_click", page(false));
    assert!(probe_stale(&remembered, &asked).is_some());
    assert!(probe_stale(&remembered, &blocked).is_some());
    assert!(probe_stale(&remembered, &other).is_none());
    let confirmed = request("playwright", "browser_click", page(true));
    assert!(probe_stale(&confirmed, &blocked).is_none());
    let mut unknown = request("playwright", "browser_click", None);
    unknown.browser_page_probe = true;
    assert!(probe_unknown(&unknown, &asked.decision).is_some());
    assert!(probe_unknown(&unknown, &blocked.decision).is_none());
}
