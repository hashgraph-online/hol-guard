use super::*;
#[test]
fn retired_direct_page_completion_cases() {
    let oracle: Value = crate::scanner_mcp_discovery::test_oracle(include_bytes!(
        "../../hol-mcp-retired-direct-oracle.json.gz"
    ));
    for row in oracle["completed"].as_array().unwrap() {
        let mut p = DiscoveryPages::new(row["protocol"].as_str().unwrap(), "3.63.0");
        for (field, ids) in row["requests"].as_object().unwrap() {
            let chain = p
                .requests
                .iter_mut()
                .find(|c| c.field == field)
                .expect("historical list field");
            chain.ids = ids
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_i64().unwrap())
                .collect();
        }
        let messages =
            super::super::frames::parse_json_value(row["messages"].as_str().unwrap()).unwrap();
        if let Some(expected) = row["replies"].as_str() {
            let expected = super::super::frames::parse_json_value(expected).unwrap();
            let actual = serde_json::to_value(responses(messages.as_array().unwrap())).unwrap();
            assert_eq!(
                super::super::contracts::contract_bytes(&actual),
                super::super::contracts::contract_bytes(&expected),
                "{row}"
            );
        }
        let actual = p.completed_fields(messages.as_array().unwrap());
        assert_eq!(serde_json::json!(actual), row["expected"], "{row}");
    }
}
