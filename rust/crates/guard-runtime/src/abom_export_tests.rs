use super::*;

fn call(rows: serde_json::Value, header: bool) -> serde_json::Value {
    let bytes =
        serde_json::to_vec(&json!({"schema": FEATURE, "header": header, "rows": rows})).unwrap();
    let result: serde_json::Value = serde_json::from_slice(&run(&bytes).unwrap()).unwrap();
    assert_eq!(
        result["request_sha256"],
        hex::encode(Sha256::digest(&bytes))
    );
    result
}

#[test]
fn literal_output_and_header_match_the_legacy_format() {
    let result = call(
        json!([[
            "é🧭|line\r\n\t",
            "codex",
            "plugin",
            "global",
            "",
            false,
            null
        ]]),
        true,
    );
    assert_eq!(result["verdicts"], json!(["unknown"]));
    assert_eq!(result["row_count"], 1);
    assert_eq!(
        result["markdown"],
        format!("{HEADER}| é🧭|line\r\n\t | codex | plugin | global | unknown | no | never |\n"),
    );
    let empty = call(json!([]), true);
    assert_eq!(empty["markdown"], HEADER);
    assert_eq!(empty["verdicts"], json!([]));
}

#[test]
fn a_legacy_near_cap_row_needs_only_one_response_even_with_control_escaping() {
    for cell in ["\u{1}".repeat(338_000), "🧭".repeat(507_000)] {
        let row = json!([[
            cell,
            "codex",
            "mcp",
            "project",
            "require-reapproval",
            true,
            "2026-10-01"
        ]]);
        let response = call(row, true);
        let bytes = serde_json::to_vec(&response).unwrap().len() + 1;
        assert!(bytes > 2_000_000 && bytes <= MAX_FRAME_BYTES);
        assert_eq!(response["row_count"], 1);
        assert_eq!(response["verdicts"], json!(["require-reapproval"]));
        assert!(response["markdown"].as_str().unwrap().contains(&cell));
    }
}

#[test]
fn refuses_unbounded_or_untyped_frames_and_verdicts() {
    assert!(run(&vec![b' '; MAX_FRAME_BYTES]).is_err());
    assert!(run(
        br#"{"schema":"abom-export-fragment-v1","header":true,"rows":[["x",0,"","",false,0,0]]}"#
    )
    .is_err());
    let oversized_action = json!({"schema": FEATURE, "header": true, "rows": [["x","codex","plugin","global","x".repeat(80),true,null]]});
    assert!(run(&serde_json::to_vec(&oversized_action).unwrap()).is_err());
}
