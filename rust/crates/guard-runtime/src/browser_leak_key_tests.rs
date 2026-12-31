use super::*;
use guard_command::browser_leak_check::{ADVICE, FORMER_ADVICE};
use guard_command::browser_leak_index::LeakPlace;

fn text(place: LeakPlace, site: &str) -> LeakFinding {
    LeakFinding::PrivateText {
        place,
        site: site.to_owned(),
    }
}

fn bank() -> LeakPlace {
    LeakPlace::Site("ledger.example-bank.com".to_owned())
}

/// A review's own reason gives the key of the finding it was made from, held or shown.
#[test]
fn a_review_carries_the_key_of_what_it_was_held_for() {
    let site = "collect.example.net".to_owned();
    for finding in [
        text(bank(), &site),
        text(LeakPlace::File, &site),
        LeakFinding::UnknownPart { site: site.clone() },
        LeakFinding::ManyAddresses { site },
    ] {
        let said = finding.reason();
        let key = of(&finding).expect("a key");
        assert!(valid(&key), "{key}");
        for reason in [
            said.clone(),
            format!("Guard did not run this step. {said} {}", finding.advice()),
            format!("Paused. This page may be steering the agent. {said}"),
        ] {
            assert_eq!(
                of_review(REASON_CODE, &reason).as_ref(),
                Some(&key),
                "{reason}"
            );
        }
        assert_eq!(of_review("native_browser_action_review", &said), None);
    }
    assert_eq!(ADVICE.len(), 3);
}

#[test]
fn a_hold_stored_with_the_former_advice_keeps_its_key() {
    let finding = text(bank(), "collect.example.net");
    for former in FORMER_ADVICE {
        let stored = format!("Guard did not run this step. {} {former}", finding.reason());
        assert_eq!(of_review(REASON_CODE, &stored), of(&finding), "{former}");
    }
}

#[test]
fn each_pair_and_each_kind_has_its_own_key() {
    let site = "collect.example.net".to_owned();
    let keys = [
        of(&text(bank(), &site)),
        of(&text(bank(), "other.example.net")),
        of(&text(LeakPlace::File, &site)),
        of(&text(LeakPlace::Command, &site)),
        of(&LeakFinding::UnknownPart { site: site.clone() }),
        of(&LeakFinding::ManyAddresses { site }),
    ];
    for (index, key) in keys.iter().enumerate() {
        assert!(key.is_some());
        assert!(!keys[index + 1..].contains(key));
    }
}

#[test]
fn a_page_without_an_address_has_no_key() {
    let place = LeakPlace::Site(UNNAMED_PAGE.to_owned());
    assert_eq!(of(&text(place, "collect.example.net")), None);
}

#[test]
fn only_a_saved_always_allow_is_saved_for_the_pair() {
    let key = of(&text(bank(), "collect.example.net")).expect("a key");
    let approval = |leaving: &str| ApprovalResolutionPlanApprovalV1 {
        harness: Some("codex".to_owned()),
        envelope: Some(guard_contracts::ApprovalResolutionPlanEnvelopeV1 {
            browser_leaving: Some(leaving.to_owned()),
            ..Default::default()
        }),
        ..Default::default()
    };
    let saved = decision(&approval(&key), true);
    assert_eq!(saved["artifact_id"], json!(key));
    assert_eq!(saved["action"], "allow");
    assert_eq!(saved["scope"], "artifact");
    assert_eq!(decision(&approval(&key), false), Value::Null);
    for other in ["", "browser-grant:v2:x", "browser-leaving:v1:ABC"] {
        assert_eq!(decision(&approval(other), true), Value::Null, "{other}");
    }
}

/// Only a step held without asking is marked, with or without an exact call to always allow.
#[test]
fn only_a_quiet_hold_is_marked_as_held() {
    let finding = text(bank(), "collect.example.net");
    let said = finding.reason();
    let held = format!("Guard did not run this step. {said} {}", finding.advice());
    let marked = |code: &str, reason: &str| {
        let mut envelope = Map::new();
        mark_held(&mut envelope, code, reason);
        envelope.get(HELD_FIELD) == Some(&json!(true))
    };
    assert!(marked(REASON_CODE, &held));
    assert!(!marked(REASON_CODE, &said));
    assert!(!marked(
        REASON_CODE,
        &format!("Paused. This page may be steering the agent. {said}")
    ));
    assert!(!marked("native_browser_reapproval_required", &held));
    // An ordinary browser review is held only when Guard says so itself.
    assert!(marked("native_mcp_tool_review", &held));
    assert!(!marked("native_mcp_tool_review", &said));
}

#[test]
fn a_queued_hold_says_what_would_leave() {
    let said = text(bank(), "collect.example.net").reason();
    let mut item = Map::new();
    item.insert("risk_summary".to_owned(), json!("Opens a page."));
    name_in_item(&mut item, "native_mcp_tool_review", "other");
    assert_eq!(item["risk_summary"], json!("Opens a page."));
    name_in_item(&mut item, REASON_CODE, &said);
    assert_eq!(item["risk_summary"], json!(said));
}

/// A card for a site the person's own request names says so once, next to its own reason.
#[test]
fn a_card_says_that_the_request_names_the_site() {
    let mut item = Map::new();
    item.insert("risk_summary".to_owned(), json!("Clicks a button."));
    let reason = format!("A click needs an answer.{REQUESTED_SITE}");
    name_in_item(&mut item, "native_mcp_tool_review", &reason);
    name_in_item(&mut item, "native_mcp_tool_review", &reason);
    assert_eq!(
        item["risk_summary"],
        json!(format!("Clicks a button.{REQUESTED_SITE}"))
    );

    item.insert("risk_summary".to_owned(), json!("Clicks a button."));
    name_in_item(
        &mut item,
        "native_mcp_tool_review",
        "A click needs an answer.",
    );
    assert_eq!(item["risk_summary"], json!("Clicks a button."));
}
