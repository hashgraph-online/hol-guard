//! BP-T086: the script question a call on an inventoried page asks.

use guard_contracts::ProviderShareableFactV1 as Fact;

use super::*;
use crate::provider_integration_queue::take_lookups;
use crate::provider_script_set::script_set;

fn hashes() -> Vec<String> {
    vec!["1".repeat(64), "2".repeat(64)]
}

/// The fixture provider, with a script-integrity capability that takes the page's inventory.
fn inventorying() -> CompiledProviderIntegrationV1 {
    let mut shipped = provider();
    let mut scripts = shipped.capabilities[0].clone();
    scripts.capability = Cap::ScriptIntegrity;
    scripts.shares = [Fact::TargetOrigin, Fact::PageScriptHashes].into();
    shipped.capabilities.push(scripts);
    shipped
}

fn script_answer(connection: &Connection, verdict: V) {
    let set = script_set(SITE, &hashes()).unwrap();
    put_signal(
        connection,
        &ProviderSignalV1 {
            version: PROVIDER_SIGNAL_V1_VERSION,
            provider_id: SHIELD.to_owned(),
            capability: Cap::ScriptIntegrity,
            subject: set.subject,
            verdict,
            reason_codes: vec!["phishing".to_owned()],
            observed_at_ms: OBSERVED,
            expires_at_ms: EXPIRES,
            inventory: ProviderInventoryV1::ProviderSide,
            state: ProviderSignalStateV1::Fresh,
        },
    )
    .unwrap();
}

fn decide(
    connection: &Connection,
    shipped: CompiledProviderIntegrationV1,
    scripts: &[String],
) -> Current {
    let providers = [shipped];
    floor(&Floor {
        connection,
        providers: &providers,
        managed: Some(&ManagedProviderSettings::none()),
        origin: SITE,
        scripts,
        now_ms: NOW,
        current: current(GuardAction::Allow),
        noise: None,
    })
}

#[test]
fn a_danger_answer_on_the_page_scripts_reviews_a_call_the_site_answer_allows() {
    let connection = connected(V::Ok);
    script_answer(&connection, V::Danger);
    let result = decide(&connection, inventorying(), &hashes());
    assert_eq!(result.action, GuardAction::Review);
    assert_eq!(result.source, PROVIDER_REVIEW_SOURCE);
    assert!(result.summary.contains("scripts on this page"));
    assert!(result
        .signals
        .contains(&format!("{PROVIDER_REVIEW_SOURCE}:{SHIELD}")));
}

#[test]
fn the_script_answer_only_tightens() {
    let connection = connected(V::Danger);
    script_answer(&connection, V::Ok);
    let result = decide(&connection, inventorying(), &hashes());
    assert_eq!(result.action, GuardAction::Review, "the site answer stands");
    assert!(!result.summary.contains("scripts on this page"));
}

#[test]
fn no_script_question_without_an_inventory_or_a_provider_that_takes_one() {
    let connection = connected(V::Ok);
    script_answer(&connection, V::Danger);
    unchanged(
        &decide(&connection, inventorying(), &[]),
        GuardAction::Allow,
    );
    unchanged(
        &decide(&connection, provider(), &hashes()),
        GuardAction::Allow,
    );
    let mut origin_only = inventorying();
    origin_only.capabilities[1].shares = [Fact::TargetOrigin].into();
    unchanged(
        &decide(&connection, origin_only, &hashes()),
        GuardAction::Allow,
    );
}

#[test]
fn another_script_set_is_another_question_and_is_queued() {
    let connection = connected(V::Ok);
    script_answer(&connection, V::Danger);
    let other = vec!["3".repeat(64)];
    unchanged(
        &decide(&connection, inventorying(), &other),
        GuardAction::Allow,
    );
    let queued = take_lookups(&connection, NOW, 8).unwrap();
    let scripts: Vec<_> = queued
        .iter()
        .filter(|lookup| lookup.capability == Cap::ScriptIntegrity)
        .collect();
    assert_eq!(scripts.len(), 1);
    assert_eq!(scripts[0].script_hashes, other);
    assert_eq!(
        scripts[0].subject,
        script_set(SITE, &other).unwrap().subject
    );
}

#[test]
fn the_page_inventory_counts_only_on_the_page_origin() {
    let hashes = hashes();
    let ctx = |page_url| crate::mcp_tool_policy_flow::Ctx {
        observations: &[],
        lookup: None,
        memo: None,
        catalog: None,
        provider_store: None,
        page_url,
        page_script_hashes: &hashes,
    };
    let on_site = ctx(Some("https://SHOP.example.com/cart"));
    assert_eq!(questions::page_scripts(&on_site, SITE), hashes.as_slice());
    let elsewhere = ctx(Some("https://other.example.com/"));
    assert!(questions::page_scripts(&elsewhere, SITE).is_empty());
    let unknown = ctx(None);
    assert!(questions::page_scripts(&unknown, SITE).is_empty());
}

#[test]
fn both_questions_of_one_call_count_against_the_session_cap() {
    // A call that asks the site and the script question raises two caution reviews, and the
    // session keeps both: past the cap, a later site-only caution is a finding, not a review.
    let connection = connected(V::Caution);
    script_answer(&connection, V::Caution);
    let mut shield = inventorying();
    shield.verified = true;
    let providers = [shield];
    let session = format!("{:032x}", 0x5c41_0001_u64);
    let run = |scripts: &[String]| {
        let call = NoiseCall::open(Some(&session)).unwrap();
        let result = floor(&Floor {
            connection: &connection,
            providers: &providers,
            managed: Some(&ManagedProviderSettings::none()),
            origin: SITE,
            scripts,
            now_ms: NOW,
            current: current(GuardAction::Allow),
            noise: Some(&call),
        });
        call.commit();
        result
    };
    let cap = guard_contracts::PROVIDER_CAUTION_REVIEWS_PER_SESSION;
    for _ in 0..cap.div_ceil(2) {
        assert_eq!(run(&hashes()).action, GuardAction::Review);
    }
    unchanged(&run(&[]), GuardAction::Allow);
}
