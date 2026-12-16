use super::*;

/// Recorded from the daemon's `export_evidence_json` and
/// `export_evidence_csv` over fixed records and a fixed `_now_iso()`.
const VECTORS: &str = include_str!("../testdata/daemon_edge_evidence_export_vectors.json");

#[test]
fn exports_match_the_recorded_daemon_bodies() {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    let exported_at = vectors["exported_at"].as_str().unwrap();
    let items = vectors["items"].as_array().unwrap();
    assert_eq!(json_text(exported_at, items).unwrap(), vectors["json"]);
    assert_eq!(csv_text(exported_at, items).unwrap(), vectors["csv"]);
    assert_eq!(json_text(exported_at, &[]).unwrap(), vectors["empty_json"]);
    assert_eq!(csv_text(exported_at, &[]).unwrap(), vectors["empty_csv"]);
}

#[test]
fn exports_keep_python_number_spelling() {
    let mut item = serde_json::Map::new();
    for field in FIELDS {
        item.insert(field.to_owned(), json!("x"));
    }
    for (number, expected) in [
        (json!(1e-7), "1e-07"),
        (json!(1e20), "1e+20"),
        (json!(1.0), "1.0"),
    ] {
        item.insert("confidence".to_owned(), number);
        let items = [Value::Object(item.clone())];
        assert!(json_text("t", &items)
            .unwrap()
            .contains(&format!("\"confidence\": {expected},")));
        assert!(csv_text("t", &items)
            .unwrap()
            .contains(&format!(",{expected},")));
    }
}

#[test]
fn the_timestamp_always_carries_microseconds() {
    let text = now().unwrap();
    assert!(text.ends_with('Z'), "{text}");
    assert_eq!(text.len(), "2026-01-02T03:04:05.000006Z".len(), "{text}");
}

#[test]
fn csv_neutralizes_formula_and_control_prefixes() {
    let mut item = serde_json::Map::new();
    for field in FIELDS {
        item.insert(field.to_owned(), json!("sample"));
    }
    for (text, expected) in [
        ("=1+2", "'=1+2"),
        ("+1", "'+1"),
        ("-1", "'-1"),
        ("@sample", "'@sample"),
        ("\tsample", "'\tsample"),
        ("\r1+2", "\"'\r1+2\""),
        ("\n1+2", "\"'\n1+2\""),
        (" sample", " sample"),
    ] {
        item.insert("created_at".to_owned(), json!(text));
        let csv = csv_text("t", &[Value::Object(item.clone())]).unwrap();
        assert!(csv.ends_with(&format!(",{expected}\r\n")), "{text:?}");
    }
}
