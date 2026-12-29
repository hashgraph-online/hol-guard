use super::*;

fn provider(rows: Vec<[SqlValue; 3]>) -> StoreResult<String> {
    let connection = Connection::open_in_memory().unwrap();
    connection.execute(
        "create table local_mcp_provider_action(cli_id,identity_hash,tool_slug,authority_hash,full_schema)",
        [],
    ).unwrap();
    for [slug, hash, schema] in rows {
        connection
            .execute(
                "insert into local_mcp_provider_action values('cli','id-é',?,?,?)",
                rusqlite::params![slug, hash, schema],
            )
            .unwrap();
    }
    provider_digest(
        &connection,
        &SqlValue::Text("cli".into()),
        &SqlValue::Text("id-é".into()),
    )
}

fn t(text: &str) -> SqlValue {
    SqlValue::Text(text.into())
}

#[test]
fn legacy_provider_digest_preserves_raw_sqlite_storage_classes_and_order() {
    // Frozen actual Python source oracle. Input insertion order differs
    // from exact tool_slug SQL order; no type coercion is acceptable.
    assert_eq!(
        provider(vec![
            [t("é"), t("hash"), SqlValue::Integer(1)],
            [t("a"), t("x"), SqlValue::Integer(0)]
        ])
        .unwrap(),
        "05bd5bc93a7adc56f488e1314739748300c518b2ca5667dc6fc4202817d9ae72"
    );
    assert_eq!(
        provider(vec![
            [t("a"), t("hash"), t("1")],
            [t("b"), SqlValue::Integer(2), SqlValue::Real(1.5)],
            [t("c"), SqlValue::Null, SqlValue::Null],
        ])
        .unwrap(),
        "7d6fcc870e9cd377f1fcf6f80ca9a0ae0a1fda7451b2baa56178f11b82bdb84e"
    );
    assert_eq!(
        provider(vec![
            [t("a"), t("x"), SqlValue::Real(f64::INFINITY)],
            [t("b"), t("y"), SqlValue::Real(f64::NEG_INFINITY)],
        ])
        .unwrap(),
        "f90ca1c7bb255de1bbb85fc36aed6ab66eee69d7a35c7460adc652239f3cb097"
    );
    assert!(provider(vec![[
        t("a"),
        SqlValue::Blob(vec![255]),
        SqlValue::Integer(1)
    ]])
    .is_err());
    assert!(provider_cell(ValueRef::Text(&[255])).is_err());
}

fn tools(raw: &str) -> StoreResult<Vec<(String, String)>> {
    tool_plan(ValueRef::Text(raw.as_bytes()))
}

fn pairs(rows: &[(&str, &str)]) -> Vec<(String, String)> {
    rows.iter()
        .map(|(name, digest)| ((*name).into(), (*digest).into()))
        .collect()
}

#[test]
fn legacy_tool_digest_preserves_large_ints_duplicate_json_keys_surrogates_and_finite_rules() {
    // Actual historical Python hashes these ASCII canonical shapes; the
    // live serde-based catalog parser is not automatically interchangeable.
    assert_eq!(tools(r#"{"complete":true,"tools":[{"name":"n","inputSchema":{"z":-0.0,"a":1844674407370955161600000000000},"outputSchema":{"x":"\ud800"},"annotations":{"\udfff":"é"}}]}"#).unwrap(),pairs(&[
        ("n","e379c0e6482d3097c351bc037c9d9aecfd88510c88fdc1ceaefe070fda726564")
    ]));
    assert_eq!(tools(r#"{"complete":false,"tools":[{"name":"a","inputSchema":{"a":1,"a":2}},{"name":"b","inputSchema":{"x":NaN}},{"name":"c","inputSchema":{"x":1e400}},{"name":"d","inputSchema":{}}]}"#).unwrap(),pairs(&[
        ("a","ace204b10f52f1836eacc85d0666ebbad43c0528e33717fc476a85656c26919d"),
        ("d","81be38e4938f330905249821aec32d138975d37fc0ea741213ad82670fa984d2"),
    ]));
    assert_eq!(tools(r#"{"complete":true,"tools":[{"name":"pair","inputSchema":{"x":"\ud83d\ude00","y":"😀","z":"\ud800","k":"\udc00"}}]}"#).unwrap(),pairs(&[
        ("pair","6e0c932656e940c6eb62b5656c211fb309843cf40471c508de3097c07177b6bb")
    ]));
    assert_eq!(tools(r#"{"complete":true,"tools":[{"name":"marker","inputSchema":{"x":"\ud800","\ud800":"\udfff","y":"\udb80\udc00","z":"\udb82\udc00"}}]}"#).unwrap(),pairs(&[
        ("marker","2932c11da7924229d5bccaf46526dd8cb119095d8a3d52836346edb32364f9e8")
    ]));
}

#[test]
fn malformed_or_duplicate_snapshot_has_no_plan_and_surrogate_name_errors_after_duplicate_check() {
    for raw in [
        r#"{"complete":true,"tools":[{"name":"a","inputSchema":{}},{"name":"a","inputSchema":{}}]}"#,
        r#"{"complete":true,"tools":[{"name":"\ud800","inputSchema":{}},{"name":"\ud800","inputSchema":{}}]}"#,
        r#"{"complete":1,"tools":[]}"#,
        "broken",
    ] {
        assert!(tools(raw).unwrap().is_empty());
    }
    assert!(tools(r#"{"complete":true,"tools":[{"name":"\ud800","inputSchema":{}}]}"#).is_err());
    assert!(
        tool_plan(ValueRef::Blob(br#"{"complete":true,"tools":[]}"#))
            .unwrap()
            .is_empty()
    );
    assert!(tool_plan(ValueRef::Null).unwrap().is_empty());
    assert!(tool_plan(ValueRef::Integer(2)).unwrap().is_empty());
    assert!(tool_plan(ValueRef::Text(&[255])).is_err());
    assert!(tools(&" ".repeat(MAX_SNAPSHOT_BYTES + 1))
        .unwrap()
        .is_empty());
    let too_many = format!(
        "{{\"complete\":true,\"tools\":[{}]}}",
        vec!["null"; MAX_SNAPSHOT_TOOLS + 1].join(",")
    );
    assert!(tools(&too_many).unwrap().is_empty());
    let digits = "9".repeat(4301);
    let too_many_digits = [
        r#"{"complete":true,"tools":[{"name":"n","inputSchema":{"x":"#,
        digits.as_str(),
        "}}]}",
    ]
    .concat();
    assert_eq!(
        parse_escaping_lone_surrogates(&too_many_digits),
        Err(JsonFailure::IntegerLimit)
    );
    assert!(tools(&too_many_digits).unwrap().is_empty());
}
