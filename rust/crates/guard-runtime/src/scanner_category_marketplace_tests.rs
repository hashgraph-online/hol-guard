use super::*;
use serde_json::json;

#[test]
fn matches_all_historical_marketplace_score_vectors() {
    let rows: Vec<Value> = [
        include_str!("../testdata/scanner_category_marketplace_parity_1.json"),
        include_str!("../testdata/scanner_category_marketplace_parity_2.json"),
        include_str!("../testdata/scanner_category_marketplace_parity_3.json"),
    ]
    .into_iter()
    .flat_map(|raw| serde_json::from_str::<Vec<Value>>(raw).unwrap())
    .collect();
    assert_eq!(rows.len(), 44);
    for (index, row) in rows.into_iter().enumerate() {
        let count = row["slot_count"].as_u64().unwrap() as usize;
        let actual = evaluate(row["facts"].clone(), count).unwrap();
        assert_eq!(actual, row["checks"], "historical vector {index}");
    }
}

#[test]
fn rejects_unknown_shape_and_outside_slots() {
    let absent = json!({
        "json": {"status": "absent"},
        "policy": {"status": "absent"},
        "sources": {"status": "absent"},
        "locations": [null, null, null],
        "error": null,
    });
    assert!(evaluate(absent.clone(), 0).is_ok());
    for (key, bad) in [
        ("locations", json!([0, null, null])),
        ("error", json!(0)),
        ("json", json!({"status":"present", "name_valid":true})),
        ("policy", json!({"status":"unknown"})),
        (
            "sources",
            json!({"status":"present", "issues":["PRIVATE_TEXT"]}),
        ),
        ("extra", json!(true)),
    ] {
        let mut request = absent.clone();
        request[key] = bad;
        assert!(evaluate(request, 0).is_err(), "{key}");
    }
}

#[test]
fn rejects_unused_aliased_missing_and_out_of_order_slots() {
    let input = json!({
        "json": {"status":"invalid_value"},
        "policy": {"status":"present","plugins":[{"kind":"not_object"}]},
        "sources": {"status":"present","issues":["invalid_entry"]},
        "locations": [0,1,2],
        "error": 3,
    });
    assert!(evaluate(input.clone(), 4).is_ok());
    assert!(evaluate(input.clone(), 5).is_err());
    assert!(evaluate(input.clone(), 3).is_err());
    for locations in [
        json!([0, 0, 2]),
        json!([1, 0, 2]),
        json!([0, null, 2]),
        json!([0, 1, 3]),
    ] {
        let mut bad = input.clone();
        bad["locations"] = locations;
        assert!(evaluate(bad, 4).is_err());
    }
    for error in [json!(2), json!(4), Value::Null] {
        let mut bad = input.clone();
        bad["error"] = error;
        assert!(evaluate(bad, 4).is_err());
    }
}
