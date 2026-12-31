use super::*;
use serde_json::json;

const ORACLE: &str = include_str!("../testdata/scanner_category_claude_parity.json");
const WINDOWS_ORACLE: &str =
    include_str!("../testdata/scanner_category_claude_windows_parity.json");

fn vectors() -> Vec<Value> {
    serde_json::from_str(ORACLE).unwrap()
}

#[test]
fn whole_category_and_shared_aggregate_match_legacy_python() {
    for (platform, oracle) in [("posix", ORACLE), ("windows", WINDOWS_ORACLE)] {
        let cases: Vec<Value> = serde_json::from_str(oracle).unwrap();
        for (index, vector) in cases.into_iter().enumerate() {
            let slots = vector["slot_count"].as_u64().unwrap() as usize;
            assert_eq!(
                evaluate(vector["facts"].clone(), slots).unwrap(),
                vector["checks"],
                "{platform} vector {index}"
            );
        }
    }
}

#[test]
fn required_nullable_fields_distinguish_explicit_null_from_omission() {
    for field in ["entry_suffix", "entry", "plugins_strict", "components"] {
        let cases = vectors();
        let original = cases
            .iter()
            .find(|row| row["facts"]["packages"][0][field].is_null())
            .unwrap();
        let slots = original["slot_count"].as_u64().unwrap() as usize;
        let mut facts = original["facts"].clone();
        assert_eq!(evaluate(facts.clone(), slots).unwrap(), original["checks"]);
        assert!(facts["packages"][0]
            .as_object_mut()
            .unwrap()
            .remove(field)
            .is_some());
        assert!(evaluate(facts, slots).is_err(), "missing {field}");
    }
    let mut entry = json!({"index": 0, "location": 0, "conflicts": null, "hooks_invalid": false});
    let present: Entry = serde_json::from_value(entry.clone()).unwrap();
    assert!(present.conflicts.0.is_none());
    entry.as_object_mut().unwrap().remove("conflicts");
    assert!(serde_json::from_value::<Entry>(entry).is_err());
}

#[test]
fn malformed_facts_never_become_completed_checks() {
    let original = vectors().remove(0);
    let slots = original["slot_count"].as_u64().unwrap() as usize;
    let facts = original["facts"].clone();
    let mut invalid = facts.clone();
    invalid["packages"][0]["manifest_location"] = json!(slots);
    assert!(evaluate(invalid, slots).is_err());
    let mut invalid = facts.clone();
    invalid["packages"][0]["components"]["hooks"][0]["arrays"] = json!(2);
    assert!(evaluate(invalid, slots).is_err());
    let mut invalid = facts.clone();
    invalid["packages"][0]["components"]["hooks"][0]["shape"] = json!("unreadable");
    assert!(evaluate(invalid, slots).is_err());
    let mut invalid = facts.clone();
    invalid["packages"][0]["components"]["skills"][0]["read"] = json!(false);
    assert!(evaluate(invalid, slots).is_err());
    let mut invalid = facts.clone();
    invalid["packages"][0]["raw_manifest"] = json!("untrusted");
    assert!(evaluate(invalid, slots).is_err());
    let mut invalid = facts.clone();
    invalid["packages"][0]
        .as_object_mut()
        .unwrap()
        .remove("entry");
    assert!(evaluate(invalid, slots).is_err());
    let mut invalid = facts.clone();
    invalid["packages"][0]["marketplace"] = json!(true);
    assert!(evaluate(invalid, slots).is_err());
    let mut invalid = facts.clone();
    invalid["packages"][0]["paths"] =
        json!(vec![json!({"field":"path","shape":"other"}); MAX_FACTS + 1]);
    assert!(evaluate(invalid, slots).is_err());
    let mut invalid = facts.clone();
    invalid["packages"][0]["paths"][0]["field"] = json!("arbitrary");
    assert!(evaluate(invalid, slots).is_err());
    let mut invalid = facts;
    let copied = invalid["packages"][0].clone();
    invalid["packages"].as_array_mut().unwrap().push(copied);
    assert!(evaluate(invalid, slots).is_err());
}
