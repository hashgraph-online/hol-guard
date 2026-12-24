use super::*;
use crate::fleet_posture_inventory::plan::{items_patch, previous_items};
use crate::fleet_posture_inventory::selection::iso;
use std::collections::BTreeMap;

const NOW: i64 = 1_800_000_000_000_000;

fn item(index: usize, path: usize) -> Map<String, Value> {
    json!({
        "kind": "skill", "harness": "codex", "name": format!("tool-{index}"),
        "version": null, "hash": format!("sha256:{index:064x}"), "source": "project",
        "pathHash": format!("sha256:{path:064x}"),
        "firstSeenAt": "2026-01-01T00:00:00Z", "lastSeenAt": "2026-01-01T00:00:00Z",
    })
    .as_object()
    .unwrap()
    .clone()
}

fn assert_same(old: &Plan, new: &Plan, stored: Option<&Map<String, Value>>) {
    assert_eq!(old.mode, new.mode);
    assert_eq!(old.items, new.items);
    assert_eq!(old.removed, new.removed);
    assert_eq!(old.next_items, new.next_items);
    assert_eq!(old.streaming, new.streaming);
    assert_eq!(old.full_complete, new.full_complete);
    let old_patch = items_patch(stored, &old.next_items);
    let new_patch = items_patch(stored, &new.next_items);
    assert_eq!(old_patch, new_patch);
    // Map equality alone cannot prove preserve_order exact serialization.
    assert_eq!(
        serde_json::to_string(&old.items).unwrap(),
        serde_json::to_string(&new.items).unwrap()
    );
    assert_eq!(
        serde_json::to_string(&old.removed).unwrap(),
        serde_json::to_string(&new.removed).unwrap()
    );
    assert_eq!(
        serde_json::to_string(&old.next_items).unwrap(),
        serde_json::to_string(&new.next_items).unwrap()
    );
    assert_eq!(
        serde_json::to_string(&old_patch).unwrap(),
        serde_json::to_string(&new_patch).unwrap()
    );
}

fn setup(n: usize) -> (BTreeMap<String, Map<String, Value>>, Map<String, Value>) {
    let mut current = BTreeMap::new();
    let mut stored = Map::new();
    for i in 0..n {
        let row = item(i, i);
        let key = item_key(&row);
        if i % 3 != 0 {
            let mut prior = tracked(&row);
            if i % 3 == 1 {
                prior["f"] = json!("old-fingerprint");
            }
            stored.insert(key.clone(), prior);
        }
        // A vanished old path with the same report identity must consume a
        // gone slot but not emit an erroneous removal.
        if i % 5 == 0 {
            let previous = item(i, 10_000 + i);
            stored.insert(item_key(&previous), tracked(&previous));
        }
        current.insert(key, row);
    }
    for i in 20_000..20_251 {
        let row = item(i, i);
        stored.insert(item_key(&row), tracked(&row));
    }
    // The old items_patch removes malformed prior entries even in digest-only.
    stored.insert("malformed-prior".to_owned(), Value::Null);
    (current, stored)
}

#[test]
fn every_limit_prepared_and_roundtrip_matches_original_planner() {
    // Includes 250 exact full, 251 streamed, simultaneous changed and gone,
    // old/changed fingerprints, invalid prior entries, and duplicate identities.
    for n in [0, 1, 249, 250, 251, 400] {
        let (current, stored) = setup(n);
        for (force_full, resuming) in [(false, false), (true, false), (false, true)] {
            let last = json!({"fullStreaming":resuming, "fullSentAt":iso(NOW).unwrap()});
            let last = last.as_object().unwrap();
            for detail in [false, true] {
                let request = Request {
                    current: &current,
                    previous: previous_items(Some(&stored)),
                    last: Some(last),
                    force_full,
                    detail,
                    now: NOW,
                };
                let prepared = request.prepare();
                assert_eq!(prepared.current_count(), n);
                let wire = prepared.to_wire().unwrap();
                let decoded = PreparedPlan::from_wire(
                    &wire,
                    Some(last),
                    previous_items(Some(&stored)),
                    force_full,
                    detail,
                    NOW,
                )
                .unwrap();
                for limit in 1..=MAX_ITEMS_PER_SYNC {
                    let old = request.plan(limit);
                    assert_same(&old, &prepared.plan(limit), Some(&stored));
                    assert_same(&old, &decoded.plan(limit), Some(&stored));
                }
                assert_same(
                    &request.digest_only(),
                    &decoded.digest_only(),
                    Some(&stored),
                );
            }
        }
    }
}

#[test]
fn first_and_weekly_refresh_share_existing_full_boundary() {
    let (current, stored) = setup(251);
    let old_last = json!({"fullSentAt":"2020-01-01T00:00:00Z"});
    for (last, prior) in [(None, None), (old_last.as_object(), Some(&stored))] {
        let request = Request {
            current: &current,
            previous: previous_items(prior),
            last,
            force_full: false,
            detail: true,
            now: NOW,
        };
        let prepared = request.prepare();
        let decoded = PreparedPlan::from_wire(
            &prepared.to_wire().unwrap(),
            last,
            previous_items(prior),
            false,
            true,
            NOW,
        )
        .unwrap();
        for limit in [1, 249, 250] {
            assert_same(&request.plan(limit), &decoded.plan(limit), prior);
        }
    }
}

#[test]
fn wire_declines_unsupported_prior_but_raw_still_matches() {
    let current = BTreeMap::new();
    let stored: Map<String, Value> = (0..=MAX_WIRE_PRIOR)
        .map(|i| (i.to_string(), json!({})))
        .collect();
    let request = Request {
        current: &current,
        previous: previous_items(Some(&stored)),
        last: None,
        force_full: false,
        detail: false,
        now: NOW,
    };
    let prepared = request.prepare();
    assert!(prepared.to_wire().is_err());
    assert_same(
        &request.digest_only(),
        &prepared.digest_only(),
        Some(&stored),
    );
}

#[test]
fn wire_rejects_bad_shapes_keys_indices_and_flag_changes() {
    let (current, stored) = setup(10);
    let last = json!({"fullStreaming":false,"fullSentAt":iso(NOW).unwrap()});
    let last = last.as_object().unwrap();
    let request = Request {
        current: &current,
        previous: previous_items(Some(&stored)),
        last: Some(last),
        force_full: true,
        detail: true,
        now: NOW,
    };
    let wire = request.prepare().to_wire().unwrap();
    let decode = |value: &Value| {
        PreparedPlan::from_wire(
            value,
            Some(last),
            previous_items(Some(&stored)),
            true,
            true,
            NOW,
        )
    };
    assert!(decode(&wire).is_ok());
    assert!(!wire["reset"][0].as_array().unwrap().is_empty());
    assert!(!wire["gone"].as_array().unwrap().is_empty());

    let mut bad = wire.clone();
    bad["unexpected"] = json!("raw");
    assert!(decode(&bad).is_err());
    let mut bad = wire.clone();
    bad["current_count"] = json!(MAX_ROWS + 1);
    assert!(decode(&bad).is_err());
    let mut bad = wire.clone();
    bad["refreshing"] = json!(false);
    assert!(decode(&bad).is_err());
    let mut bad = wire.clone();
    bad["changed"][0]["item"]["config_path"] = json!("/synthetic/not-a-report-field");
    assert!(decode(&bad).is_err());
    let mut bad = wire.clone();
    bad["changed"][0]["key"] = json!("not-the-report-key");
    assert!(decode(&bad).is_err());
    let mut bad = wire.clone();
    bad["gone"][0]["prior_index"] = json!(MAX_WIRE_PRIOR + 1);
    assert!(decode(&bad).is_err());
    let mut bad = wire.clone();
    bad["gone"][0]["prior_index"] = wire["reset"][0][0].clone();
    assert!(decode(&bad).is_err());
    let mut bad = wire.clone();
    bad["reset"][0] = json!([wire["reset"][0][0], wire["reset"][0][0]]);
    assert!(decode(&bad).is_err());

    // Starting-refresh gone must account for all prior keys not reset.
    let mut bad = wire.clone();
    let gone_count = bad["gone_count"].as_u64().unwrap() - 1;
    bad["gone_count"] = json!(gone_count);
    bad["gone"]
        .as_array_mut()
        .unwrap()
        .truncate(gone_count.min(MAX_ITEMS_PER_SYNC as u64) as usize);
    assert!(decode(&bad).is_err());

    // Prior keys may be arbitrary old text, including malformed entries.
    // The preparation carries only indices and never that text.
    let text = serde_json::to_string(&wire).unwrap();
    assert!(!text.contains("malformed-prior"));
    assert!(!text.contains("config_path"));
}

#[test]
fn nonstarting_wire_refuses_impossible_shared_or_new_key_counts() {
    let row = item(7, 7);
    let current = BTreeMap::from([(item_key(&row), row.clone())]);
    let last = json!({"fullStreaming":false,"fullSentAt":iso(NOW).unwrap()});
    let last = last.as_object().unwrap();

    // Empty prior, one current key: that key must be changed.
    let empty = Map::new();
    let request = Request {
        current: &current,
        previous: Some(empty.clone()),
        last: Some(last),
        force_full: false,
        detail: true,
        now: NOW,
    };
    let wire = request.prepare().to_wire().unwrap();
    let decode = |value: &Value| {
        PreparedPlan::from_wire(value, Some(last), Some(empty.clone()), false, true, NOW)
    };
    assert!(decode(&wire).is_ok());
    let mut bad = wire.clone();
    bad["changed_count"] = json!(0);
    bad["changed"] = json!([]);
    assert!(decode(&bad).is_err());

    // Three prior keys, one current: at least two prior keys must be gone.
    let mut prior = Map::new();
    for i in [7, 8, 9] {
        let row = item(i, i);
        prior.insert(item_key(&row), tracked(&row));
    }
    let request = Request {
        current: &current,
        previous: Some(prior.clone()),
        last: Some(last),
        force_full: false,
        detail: true,
        now: NOW,
    };
    let wire = request.prepare().to_wire().unwrap();
    let decode = |value: &Value| {
        PreparedPlan::from_wire(value, Some(last), Some(prior.clone()), false, true, NOW)
    };
    assert!(decode(&wire).is_ok());
    assert_eq!(wire["gone_count"], json!(2));
    let mut bad = wire.clone();
    bad["gone_count"] = json!(1);
    bad["gone"].as_array_mut().unwrap().truncate(1);
    assert!(decode(&bad).is_err());
}

#[test]
fn nonstarting_wire_requires_removal_for_new_key_replacement() {
    let old = item(7, 7);
    let new = item(8, 8);
    let current = BTreeMap::from([(item_key(&new), new)]);
    let prior = Map::from_iter([(item_key(&old), tracked(&old))]);
    let last = json!({"fullStreaming":false,"fullSentAt":iso(NOW).unwrap()});
    let last = last.as_object().unwrap();
    let request = Request {
        current: &current,
        previous: Some(prior.clone()),
        last: Some(last),
        force_full: false,
        detail: true,
        now: NOW,
    };
    let wire = request.prepare().to_wire().unwrap();
    let decode = |value: &Value| {
        PreparedPlan::from_wire(value, Some(last), Some(prior.clone()), false, true, NOW)
    };
    assert_eq!(wire["gone_count"], json!(1));
    assert!(decode(&wire).is_ok());
    let mut bad = wire;
    bad["gone_count"] = json!(0);
    bad["gone"] = json!([]);
    assert!(decode(&bad).is_err());
}

fn sorted_prior_rows(count: usize) -> BTreeMap<String, Map<String, Value>> {
    (0..count)
        .map(|index| {
            let row = item(index, index);
            (item_key(&row), row)
        })
        .collect()
}

fn changed_sources<'a>(
    rows: impl Iterator<Item = (&'a String, &'a Map<String, Value>)>,
) -> BTreeMap<String, Map<String, Value>> {
    rows.map(|(key, row)| {
        let mut row = row.clone();
        row.insert("source".to_owned(), json!("user"));
        assert_eq!(item_key(&row), *key);
        (key.clone(), row)
    })
    .collect()
}

#[test]
fn nonstarting_wire_rejects_a_removal_suffix_that_cannot_follow_its_prefix() {
    let rows = sorted_prior_rows(MAX_ITEMS_PER_SYNC + 2);
    let prior: Map<String, Value> = rows
        .iter()
        .map(|(key, row)| (key.clone(), tracked(row)))
        .collect();
    let current = changed_sources(rows.iter().take(1));
    let last = json!({"fullStreaming":false,"fullSentAt":iso(NOW).unwrap()});
    let last = last.as_object().unwrap();
    let request = Request {
        current: &current,
        previous: Some(prior.clone()),
        last: Some(last),
        force_full: false,
        detail: true,
        now: NOW,
    };
    let wire = request.prepare().to_wire().unwrap();
    let decode = |value: &Value| {
        PreparedPlan::from_wire(value, Some(last), Some(prior.clone()), false, true, NOW)
    };
    let prepared = decode(&wire).unwrap();
    assert_same(
        &request.plan(MAX_ITEMS_PER_SYNC),
        &prepared.plan(MAX_ITEMS_PER_SYNC),
        Some(&prior),
    );
    assert_eq!(wire["gone_count"], json!(MAX_ITEMS_PER_SYNC + 1));

    let mut bad = wire;
    // Carry indices 2..=251 instead of the real 1..=250. There is
    // no possible omitted removal after the carried prefix.
    for entry in bad["gone"].as_array_mut().unwrap() {
        entry["prior_index"] = json!(entry["prior_index"].as_u64().unwrap() + 1);
    }
    assert!(decode(&bad).is_err());
}

#[test]
fn nonstarting_wire_rejects_a_retained_change_suffix_that_cannot_follow_its_prefix() {
    let rows = sorted_prior_rows(MAX_ITEMS_PER_SYNC + 1);
    let prior: Map<String, Value> = rows
        .iter()
        .map(|(key, row)| (key.clone(), tracked(row)))
        .collect();
    let current = changed_sources(rows.iter());
    let last = json!({"fullStreaming":false,"fullSentAt":iso(NOW).unwrap()});
    let last = last.as_object().unwrap();
    let request = Request {
        current: &current,
        previous: Some(prior.clone()),
        last: Some(last),
        force_full: false,
        detail: true,
        now: NOW,
    };
    let wire = request.prepare().to_wire().unwrap();
    let decode = |value: &Value| {
        PreparedPlan::from_wire(value, Some(last), Some(prior.clone()), false, true, NOW)
    };
    let prepared = decode(&wire).unwrap();
    assert_same(
        &request.plan(MAX_ITEMS_PER_SYNC),
        &prepared.plan(MAX_ITEMS_PER_SYNC),
        Some(&prior),
    );
    assert_eq!(wire["changed_count"], json!(MAX_ITEMS_PER_SYNC + 1));

    let mut bad = wire;
    // The missing retained change sorts before this carried prefix.
    bad["changed"] = json!(current
        .iter()
        .skip(1)
        .map(|(key, row)| json!({"key":key,"item":row}))
        .collect::<Vec<_>>());
    assert!(decode(&bad).is_err());
}

#[test]
fn nonstarting_wire_rejects_suffixes_that_require_the_same_last_prior_key() {
    let rows = sorted_prior_rows(2 * (MAX_ITEMS_PER_SYNC + 1));
    let prior: Map<String, Value> = rows
        .iter()
        .map(|(key, row)| (key.clone(), tracked(row)))
        .collect();
    let current = changed_sources(rows.iter().skip(MAX_ITEMS_PER_SYNC + 1));
    let last = json!({"fullStreaming":false,"fullSentAt":iso(NOW).unwrap()});
    let last = last.as_object().unwrap();
    let request = Request {
        current: &current,
        previous: Some(prior.clone()),
        last: Some(last),
        force_full: false,
        detail: true,
        now: NOW,
    };
    let wire = request.prepare().to_wire().unwrap();
    let decode = |value: &Value| {
        PreparedPlan::from_wire(value, Some(last), Some(prior.clone()), false, true, NOW)
    };
    let prepared = decode(&wire).unwrap();
    assert_same(
        &request.plan(MAX_ITEMS_PER_SYNC),
        &prepared.plan(MAX_ITEMS_PER_SYNC),
        Some(&prior),
    );
    assert_eq!(wire["changed_count"], json!(MAX_ITEMS_PER_SYNC + 1));
    assert_eq!(wire["gone_count"], json!(MAX_ITEMS_PER_SYNC + 1));

    let mut bad = wire;
    // Move the carried gone prefix from 0..249 to 1..250.
    // Both omitted entries can separately use the last prior key, but
    // neither can use prior index zero. They cannot both use the last key.
    for entry in bad["gone"].as_array_mut().unwrap() {
        entry["prior_index"] = json!(entry["prior_index"].as_u64().unwrap() + 1);
    }
    assert!(decode(&bad).is_err());
}
