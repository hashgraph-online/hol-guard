use super::*;
#[test]
fn historical_synthetic_frames() {
    let rows: Vec<Value> = crate::scanner_mcp_discovery::test_oracle(include_bytes!(
        "../../hol-mcp-discovery-oracle.json.gz"
    ));
    for row in rows.iter().filter(|r| r["op"] == "discovery_pages") {
        let session = row["request"]["protocol"] != "2026-07-28";
        let advances = row["result"]["advances"].as_array().unwrap();
        for (i, a) in advances.iter().enumerate() {
            let raw = a["stdout"].as_str().unwrap();
            let parsed = parse_frames(raw.as_bytes(), session, false);
            if row["request"]["variant"] == "partial_frame" && i == 1 {
                assert_eq!(parsed, Err(ParseFailure::Syntax));
            } else {
                assert!(parsed.is_ok(), "{}", a);
            }
        }
    }
}
#[test]
fn strict_synthetic_controls() {
    for raw in [
        r#"{"jsonrpc":"2.0","result":{"name":"a","name":"b"}}"#,
        r#"{"jsonrpc":"2.0","result":{"n":1e500}}"#,
        r#"{"jsonrpc":"2.0","result":{"n":NaN}}"#,
        r#"{"jsonrpc":"2.0","result":{"a":1,"\u0061":2}}"#,
        r#"[{"jsonrpc":"2.0"}]"#,
    ] {
        assert_eq!(
            parse_frames(raw.as_bytes(), false, false),
            Err(ParseFailure::Contract),
            "{raw}"
        );
    }
    let raw = r#"{"jsonrpc":"2.0","result":{"n":1.00000000000000000001}}"#;
    let parsed = parse_frames(raw.as_bytes(), false, false).unwrap();
    assert_eq!(
        parsed[0]["result"]["n"].to_string(),
        "1.00000000000000000001"
    );
    let framed = format!("Content-Length: {}\r\n\r\n{}", raw.len(), raw);
    assert_eq!(
        parse_frames(framed.as_bytes(), false, false).unwrap(),
        parsed
    );
    assert_eq!(
        parse_frames(&framed.as_bytes()[..framed.len() - 1], false, false),
        Err(ParseFailure::Syntax)
    );
}

#[test]
fn frame_grammar_historical_vectors() {
    let rows: Vec<Value> = crate::scanner_mcp_discovery::test_oracle(include_bytes!(
        "../../hol-mcp-frames-oracle.json.gz"
    ));
    let mut discrepancies = 0;
    for row in rows {
        let actual = parse_frames(
            row["raw"].as_str().unwrap().as_bytes(),
            row["session"].as_bool().unwrap(),
            row["march"].as_bool().unwrap(),
        );
        let status = match &actual {
            Ok(_) => "ok",
            Err(ParseFailure::Syntax) => "Syntax",
            Err(ParseFailure::Contract) => "Contract",
        };
        if status != row["status"] || actual.as_ref().is_ok_and(|v| row["count"] != v.len()) {
            eprintln!("mismatch {row} actual={status}");
            discrepancies += 1;
        }
    }
    assert_eq!(discrepancies, 0);
}
