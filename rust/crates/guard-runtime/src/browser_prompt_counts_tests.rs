use std::collections::{BTreeMap, BTreeSet};

use rusqlite::Connection;
use serde_json::{json, Map, Value};

use super::{prompt_count_items, site_counts, SiteCount, SUGGEST_AFTER};
use crate::browser_prompt_stats::{record_raised, site_digest};

const SHOP: &str = "https://shop.example.test";
const DOCS: &str = "https://docs.example.test";

fn intent(origin: &str, code: &str, driver: char) -> Map<String, Value> {
    let Value::Object(intent) = json!({
        "target_origin": origin,
        "intent": code,
        "driver_identity_hash": driver.to_string().repeat(64),
    }) else {
        unreachable!()
    };
    intent
}

fn count(raised: i64, allowed: i64, denied: i64) -> SiteCount {
    SiteCount {
        raised,
        allowed,
        denied,
        expired: 0,
    }
}

fn names(origins: &[&str]) -> BTreeMap<String, String> {
    origins
        .iter()
        .map(|origin| (site_digest(origin).expect("digest"), (*origin).to_owned()))
        .collect()
}

#[test]
fn counts_sum_every_driver_and_intent_of_a_site() {
    let connection = Connection::open_in_memory().expect("store");
    assert!(site_counts(&connection).expect("no table").is_empty());
    record_raised(&connection, Some(&intent(SHOP, "browser.click", 'c')));
    record_raised(&connection, Some(&intent(SHOP, "browser.navigate", 'c')));
    record_raised(&connection, Some(&intent(SHOP, "browser.click", 'd')));
    record_raised(&connection, Some(&intent(DOCS, "browser.click", 'c')));
    connection
        .execute("update browser_prompt_stats set allowed = raised", [])
        .expect("answer");
    let counts = site_counts(&connection).expect("counts");
    assert_eq!(counts[&site_digest(SHOP).expect("shop")], count(3, 3, 0));
    assert_eq!(counts[&site_digest(DOCS).expect("docs")], count(1, 1, 0));
}

#[test]
fn only_sites_a_session_names_are_listed_most_asked_first() {
    let counts: BTreeMap<String, SiteCount> = [
        (site_digest(SHOP).expect("shop"), count(2, 2, 0)),
        (site_digest(DOCS).expect("docs"), count(5, 1, 0)),
        ("e".repeat(64), count(9, 9, 0)),
    ]
    .into_iter()
    .collect();
    let items = prompt_count_items(&counts, &names(&[SHOP, DOCS]), &BTreeSet::new(), 10);
    let sites: Vec<&str> = items
        .iter()
        .filter_map(|item| item["site"].as_str())
        .collect();
    assert_eq!(sites, [DOCS, SHOP]);
    let text = serde_json::to_string(&items).expect("json");
    assert!(
        !text.contains(&"e".repeat(64)),
        "an unnamed digest stays out"
    );
    assert_eq!(
        prompt_count_items(&counts, &names(&[SHOP, DOCS]), &BTreeSet::new(), 1).len(),
        1
    );
}

#[test]
fn the_grant_is_suggested_only_for_a_site_always_allowed_and_not_yet_granted() {
    let shop = site_digest(SHOP).expect("shop");
    let suggested = |count: SiteCount, granted: &BTreeSet<String>| {
        let counts: BTreeMap<String, SiteCount> = [(shop.clone(), count)].into_iter().collect();
        prompt_count_items(&counts, &names(&[SHOP]), granted, 10)[0]["suggest_site_grant"]
            .as_bool()
            .expect("flag")
    };
    let none = BTreeSet::new();
    assert!(suggested(count(SUGGEST_AFTER, SUGGEST_AFTER, 0), &none));
    assert!(!suggested(
        count(SUGGEST_AFTER - 1, SUGGEST_AFTER - 1, 0),
        &none
    ));
    assert!(!suggested(
        count(SUGGEST_AFTER + 1, SUGGEST_AFTER, 1),
        &none
    ));
    // A review still pending, timed out or cancelled was raised but never allowed.
    assert!(!suggested(
        count(SUGGEST_AFTER + 2, SUGGEST_AFTER, 0),
        &none
    ));
    let granted: BTreeSet<String> = [shop.clone()].into_iter().collect();
    assert!(!suggested(count(SUGGEST_AFTER, SUGGEST_AFTER, 0), &granted));
}
