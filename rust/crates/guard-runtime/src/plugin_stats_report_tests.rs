use super::*;

#[test]
fn fixed_endpoint_keeps_untrusted_slug_in_one_component() {
    assert_eq!(
        endpoint("synthetic/tool ß?", true).unwrap(),
        "https://hol.org/api/v1/guard/plugins/synthetic%2Ftool%20%C3%9F%3F/stats"
    );
    assert_eq!(endpoint("synthetic/tool", false), Err(MISSING_KEY));
    assert_eq!(TIMEOUT_SECONDS, 20);
}

#[test]
fn absent_private_counts_remain_withheld_and_booleans_are_not_counts() {
    let raw = br#"{"apiVersion":"v1","plugin":"synthetic/tool",
       "listing":{"window":{"from":"2030-01-01T00:00:00Z","to":"2030-01-29T00:00:00Z"},"measured":true,
                  "views":1234567890123456789012,"uniqueVisitors":true,"installClicks":-12345},
       "attestedInstalls":{"week":"2030-W04","minMachines":5,"machines":null,"viaGuard":false,
                          "byRuntime":[null,{"runtime":"codex","machines":null}]}}"#;
    let text = report("synthetic/tool", Reply::Body(raw), false).unwrap();
    assert_eq!(
        text,
        concat!(
            "synthetic/tool\n\nListing, last 28 days (2030-01-01 to 2030-01-29 UTC)\n",
            "  views            1,234,567,890,123,456,789,012\n",
            "  unique visitors  not measured\n  install clicks   -12,345\n\n",
            "Attested installs, week 2030-W04 (counts under 5 machines are withheld)\n",
            "  machines         under 5\n  via hol-guard    under 5\n  codex            under 5\n"
        )
    );
}

#[test]
fn canonical_json_preserves_regular_order_and_python_numeric_types() {
    let body = br#"{"apiVersion":"v1","z":[1.0,true],"plugin":"x\/y","alpha":"\ud83d\ude00","active":null}"#;
    assert_eq!(
        report("x/y", Reply::Body(body), true).unwrap(),
        "{\n  \"active\": null,\n  \"alpha\": \"\\ud83d\\ude00\",\n  \"apiVersion\": \"v1\",\n  \"plugin\": \"x/y\",\n  \"z\": [\n    1.0,\n    true\n  ]\n}\n"
    );
}

#[test]
fn response_errors_do_not_emit_a_partial_or_misleading_report() {
    for (reply, reason) in [
        (
            Reply::Refused(400),
            "Use a HOL listing slug such as owner/plugin.",
        ),
        (Reply::Refused(401), "HOL did not accept"),
        (Reply::Refused(403), "does not own synthetic/tool"),
        (Reply::Refused(503), "HTTP 503"),
        (Reply::Unavailable, UNAVAILABLE),
        (Reply::Body(b"{"), INVALID_JSON),
        (Reply::Body(br#"{"apiVersion":"v2"}"#), WRONG_SHAPE),
    ] {
        assert!(report("synthetic/tool", reply, false).err().is_some_and(
            |error| matches!(error, ReportError::Message(message) if message.contains(reason))
        ));
    }
    let mut body = br#"{"apiVersion":"v1"}"#.to_vec();
    body.resize(RESPONSE_LIMIT, b' ');
    assert!(report("synthetic/tool", Reply::Body(&body), false).is_ok());
    body.push(b' ');
    assert_eq!(
        report("synthetic/tool", Reply::Body(&body), false),
        Err(ReportError::Message(TOO_LARGE.to_owned()))
    );
}

#[test]
fn byte_decoding_keeps_bounded_unicode_responses() {
    let value = "{\"apiVersion\":\"v1\",\"plugin\":\"\\u00e9\"}";
    let mut utf16 = vec![0xff, 0xfe];
    utf16.extend(value.encode_utf16().flat_map(u16::to_le_bytes));
    let utf32 = value
        .chars()
        .flat_map(|c| (c as u32).to_be_bytes())
        .collect::<Vec<_>>();
    for bytes in [value.as_bytes(), &utf16, &utf32] {
        assert!(report("synthetic/tool", Reply::Body(bytes), false)
            .unwrap()
            .starts_with("é\n"));
    }
}

#[test]
fn public_output_matches_python_stats_for_response_shapes() {
    // Captured from plugin_kit.stats.render_stats and the actual CLI's JSON
    // formatting, without key lookup or network access.
    let cases: serde_json::Value = serde_json::from_str(include_str!(
        "../tests/fixtures/plugin_stats_python_parity.json"
    ))
    .unwrap();
    for case in cases.as_array().unwrap() {
        let input = case["input"].as_str().unwrap().as_bytes();
        for (json, expected) in [(false, "text"), (true, "json")] {
            assert_eq!(
                report("sample/tool", Reply::Body(input), json).unwrap(),
                case[expected].as_str().unwrap(),
                "case {} mode {expected}",
                case["case"],
            );
        }
    }
}

#[test]
fn unusually_wide_output_can_be_reported_without_a_partial_document() {
    let items = format!("{}0{}", "[".repeat(250), "]".repeat(250));
    let body = format!(
        r#"{{"apiVersion":"v1","nested":[{}]}}"#,
        std::iter::repeat_n(items.as_str(), 100)
            .collect::<Vec<_>>()
            .join(","),
    );
    assert!(body.len() < RESPONSE_LIMIT);
    assert_eq!(
        report("sample/tool", Reply::Body(body.as_bytes()), true),
        Err(ReportError::OutputLimit)
    );
}

#[test]
fn wide_text_stops_before_returning_a_partial_report() {
    let rows = std::iter::repeat_n(r#"{"runtime":"local","machines":null}"#, 75)
        .collect::<Vec<_>>()
        .join(",");
    let body = format!(
        r#"{{"apiVersion":"v1","attestedInstalls":{{"minMachines":"{}","byRuntime":[{rows}]}}}}"#,
        "x".repeat(32_000)
    );
    assert!(body.len() < RESPONSE_LIMIT);
    assert_eq!(
        report("sample/tool", Reply::Body(body.as_bytes()), false),
        Err(ReportError::OutputLimit)
    );
}

#[test]
fn private_use_and_lone_surrogates_remain_distinct_in_the_rust_report() {
    let body = format!(
        r#"{{"apiVersion":"v1","plugin":"{}","extra":{{"{}":1,"\ud800":2}}}}"#,
        '\u{f0800}', '\u{f0000}'
    );
    let rendered = report("sample/tool", Reply::Body(body.as_bytes()), true).unwrap();
    assert!(rendered.contains(r#""\ud800": 2,"#));
    assert!(rendered.contains(r#""\udb80\udc00": 1"#));
    assert!(report("sample/tool", Reply::Body(body.as_bytes()), false)
        .unwrap()
        .starts_with("\u{f0800}\n"));
}

#[test]
fn encoded_surrogate_compatibility_does_not_accept_ordinary_invalid_utf8() {
    let mut body = br#"{"apiVersion":"v1","extra":""#.to_vec();
    body.extend([0xed, 0xa0, 0x80]);
    body.extend(b"\"}");
    assert_eq!(
        report("sample/tool", Reply::Body(&body), true),
        Err(ReportError::PythonCompatibility)
    );
    assert_eq!(
        report("sample/tool", Reply::Body(&[0xc0, 0x80]), true),
        Err(ReportError::Message(INVALID_JSON.to_owned()))
    );
    let mut wide = vec![0xff, 0xfe];
    for unit in r#"{"apiVersion":"v1","extra":""#
        .encode_utf16()
        .chain([0xd800])
        .chain("\"}".encode_utf16())
    {
        wide.extend(unit.to_le_bytes());
    }
    assert_eq!(
        report("sample/tool", Reply::Body(&wide), true),
        Err(ReportError::PythonCompatibility)
    );
}

#[test]
fn non_ascii_nested_repr_keeps_python_text_compatibility_only() {
    let raw = br#"{"apiVersion":"v1","plugin":["\u2028"]}"#;
    assert_eq!(
        report("sample/tool", Reply::Body(raw), false),
        Err(ReportError::PythonCompatibility)
    );
    assert!(report("sample/tool", Reply::Body(raw), true)
        .unwrap()
        .contains("\\u2028"));
}
