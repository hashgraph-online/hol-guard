//! Redacted discovery trace: never emit private names, URLs, cursor values or error text.
use serde_json::{Map, Value};
use std::collections::BTreeSet;
const ALLOWED_RESULTS: &[&str] = &[
    "protocolVersion",
    "supportedVersions",
    "capabilities",
    "tools",
    "resources",
    "prompts",
    "tasks",
    "extensions",
];
const ALLOWED_CAPABILITIES: &[&str] = &[
    "tools",
    "resources",
    "prompts",
    "logging",
    "completions",
    "tasks",
    "extensions",
];
pub const VERSIONS: [&str; 4] = ["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"];

fn integer_or_bool(value: &Value) -> bool {
    value.is_boolean()
        || value
            .as_number()
            .is_some_and(|n| !n.to_string().contains(['.', 'e', 'E']))
}
fn keys(map: &Map<String, Value>, allowed: &[&str]) -> Value {
    let selected: BTreeSet<&str> = map
        .keys()
        .map(String::as_str)
        .filter(|k| allowed.contains(k))
        .collect();
    serde_json::json!(selected)
}
pub fn trace_summary(
    messages: &[Value],
    skill_requests: &BTreeSet<i64>,
    protocol: Option<&str>,
    first_tools: i64,
    inventory: Option<(&str, &Map<String, Value>)>,
) -> String {
    let mut summary = Vec::new();
    for message in messages {
        let Some(message) = message.as_object() else {
            continue;
        };
        if message.contains_key("method") {
            continue;
        }
        let mut entry = Map::new();
        if let Some(id) = message.get("id").filter(|v| integer_or_bool(v)) {
            entry.insert("id".to_owned(), id.clone());
        }
        let id = entry
            .get("id")
            .and_then(|v| v.as_i64().or_else(|| v.as_bool().map(i64::from)));
        if let Some((hash, counts)) = inventory.filter(|_| id == Some(first_tools)) {
            entry.insert(
                "toolInventory".to_owned(),
                serde_json::json!({"sha256":hash,"declaredEffects":counts}),
            );
        }
        if let Some(code) = message
            .get("error")
            .and_then(|v| v.get("code"))
            .filter(|v| integer_or_bool(v))
        {
            entry.insert("errorCode".to_owned(), code.clone());
        }
        if let Some(result) = message.get("result").and_then(Value::as_object) {
            entry.insert("resultKeys".to_owned(), keys(result, ALLOWED_RESULTS));
            if let Some(v) = result.get("resultType") {
                entry.insert(
                    "resultComplete".to_owned(),
                    Value::Bool(v.as_str() == Some("complete")),
                );
            }
            if result.get("nextCursor").is_some_and(|v| !v.is_null()) {
                entry.insert("hasNextPage".to_owned(), Value::Bool(true));
            }
            for field in [
                "tools",
                "resources",
                "prompts",
                "tasks",
                "extensions",
                "skills",
            ] {
                if field == "skills"
                    && !message
                        .get("id")
                        .and_then(Value::as_i64)
                        .is_some_and(|i| skill_requests.contains(&i))
                {
                    continue;
                }
                if let Some(values) = result.get(field).and_then(Value::as_array) {
                    entry.insert(format!("{field}Count"), serde_json::json!(values.len()));
                }
            }
            if let Some(caps) = result.get("capabilities").and_then(Value::as_object) {
                entry.insert("capabilities".to_owned(), keys(caps, ALLOWED_CAPABILITIES));
                if protocol == Some(VERSIONS[0])
                    && id == Some(1)
                    && caps
                        .get("extensions")
                        .and_then(|v| v.get("io.modelcontextprotocol/tasks"))
                        .is_some_and(Value::is_object)
                {
                    entry.insert("taskExtensionAdvertised".to_owned(), Value::Bool(true));
                }
            }
            if let Some(version) = result
                .get("protocolVersion")
                .and_then(Value::as_str)
                .filter(|v| VERSIONS.contains(v))
            {
                entry.insert("protocolVersion".to_owned(), serde_json::json!(version));
            }
            if let Some(versions) = result.get("supportedVersions").and_then(Value::as_array) {
                entry.insert(
                    "supportedVersions".to_owned(),
                    serde_json::json!(VERSIONS
                        .iter()
                        .filter(|v| versions.iter().any(|s| s.as_str() == Some(**v)))
                        .collect::<Vec<_>>()),
                );
            }
        }
        summary.push(Value::Object(entry));
    }
    serde_json::to_string(&summary).expect("JSON data serializes")
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn synthetic_historical_trace_parity() {
        let rows: Vec<Value> = crate::scanner_mcp_discovery::test_oracle(include_bytes!(
            "../../hol-mcp-discovery-oracle.json.gz"
        ));
        let mut count = 0;
        for row in rows.iter().filter(|r| r["op"] == "discovery_pages") {
            let result = &row["result"];
            let Some(expected) = result["summary"].as_str() else {
                continue;
            };
            let stdout = result["advances"].as_array().unwrap().last().unwrap()["stdout"]
                .as_str()
                .unwrap();
            let messages = stdout
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect::<Vec<Value>>();
            let actual = trace_summary(
                &messages,
                &BTreeSet::new(),
                row["request"]["protocol"].as_str(),
                2,
                None,
            );
            assert_eq!(actual, expected, "{}", row["request"]);
            count += 1;
        }
        assert_eq!(count, 96);
    }
}
