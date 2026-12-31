//! One bounded request to the selected scanner runtime for an observed ecosystem category.
use std::io::{self, Read};

use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

#[path = "scanner_category_best_practices.rs"]
mod best_practices;
#[path = "scanner_category_claude.rs"]
mod claude;
#[path = "scanner_category_code_quality.rs"]
mod code_quality;
#[path = "scanner_category_gemini.rs"]
mod gemini;
#[path = "scanner_category_kimi.rs"]
mod kimi;
#[path = "scanner_category_marketplace.rs"]
mod marketplace;
#[path = "scanner_category_operational_security.rs"]
mod operational_security;

pub(crate) const COMMAND: &str = "scanner-category-validation";
pub(crate) const BEST_PRACTICES_FEATURE: &str = "native-scanner-best-practices-category-v1";
pub(crate) const OPERATIONAL_SECURITY_FEATURE: &str =
    "native-scanner-operational-security-category-v1";
pub(crate) const CLAUDE_FEATURE: &str = "native-scanner-claude-category-v1";
pub(crate) const GEMINI_FEATURE: &str = "native-scanner-gemini-category-v1";
pub(crate) const MARKETPLACE_FEATURE: &str = "native-scanner-marketplace-category-v1";
pub(crate) const KIMI_FEATURE: &str = "native-scanner-kimi-category-v1";
pub(crate) const CODE_QUALITY_FEATURE: &str = "native-scanner-code-quality-category-v1";
const REQUEST_SCHEMA: &str = "guard-scanner-category-request.v1";
const RESULT_SCHEMA: &str = "guard-scanner-category-result.v1";
const MAX_REQUEST: usize = 512 * 1024;
const MAX_RESULT: usize = 2 * 1024 * 1024;
const MAX_SLOTS: usize = 16384;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    category: String,
    slot_count: usize,
    facts: Value,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(crate) fn run(reader: impl Read) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take((MAX_REQUEST + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_REQUEST {
        return Err(invalid("scanner category request too large"));
    }
    let request: Request = serde_json::from_slice(&bytes)?;
    if request.schema != REQUEST_SCHEMA || request.slot_count > MAX_SLOTS {
        return Err(invalid("invalid scanner category request"));
    }
    let checks = match request.category.as_str() {
        "best-practices" => best_practices::evaluate(request.facts, request.slot_count),
        "operational-security" => operational_security::evaluate(request.facts, request.slot_count),
        "claude" => claude::evaluate(request.facts, request.slot_count),
        "gemini" => gemini::evaluate(request.facts, request.slot_count),
        "marketplace" => marketplace::evaluate(request.facts, request.slot_count),
        "kimi" => kimi::evaluate(request.facts, request.slot_count),
        "code-quality" => {
            code_quality::evaluate(request.facts, request.slot_count).map(Value::Array)
        }
        _ => return Err(invalid("unknown scanner category")),
    }
    .map_err(invalid)?;
    // The Python caller supplied compact ASCII wire bytes verbatim. Hash
    // the actual input, not a reserialization of the parsed facts.
    let request_sha256 = format!("{:x}", Sha256::digest(&bytes));
    let out = serde_json::to_vec(&json!({
        "schema": RESULT_SCHEMA,
        "category": request.category,
        "request_sha256": request_sha256,
        "checks": checks,
    }))?;
    if out.len() > MAX_RESULT {
        return Ok(serde_json::to_vec(&json!({
            "schema": RESULT_SCHEMA,
            "category": request.category,
            "request_sha256": request_sha256,
            "result": "output_limit",
        }))?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn category_reply_binds_exact_wire_bytes_and_category() {
        let wire = br#"{ "schema":"guard-scanner-category-request.v1", "category":"gemini","slot_count":4,"facts":{"name_present":true,"decimal_version":"0.0.0","command_valid":[],"context":"absent","mcp":"absent","exclude_tools_valid":true,"hooks_incomplete":false,"transport_hardened":[]} }"#;
        let result: Value = serde_json::from_slice(&run(wire.as_slice()).unwrap()).unwrap();
        assert_eq!(result["schema"], RESULT_SCHEMA);
        assert_eq!(result["category"], "gemini");
        assert_eq!(
            result["request_sha256"],
            format!("{:x}", Sha256::digest(wire))
        );
        assert_eq!(result["checks"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn category_request_rejects_unknown_fields_and_outside_slots() {
        for request in [
            json!({"schema":REQUEST_SCHEMA,"category":"unknown","slot_count":0,"facts":{}}),
            json!({"schema":REQUEST_SCHEMA,"category":"opencode","slot_count":0,"facts":{}}),
            json!({"schema":REQUEST_SCHEMA,"category":"gemini","slot_count":MAX_SLOTS+1,"facts":{}}),
            json!({"schema":REQUEST_SCHEMA,"category":"gemini","slot_count":0,"facts":{},"additional":true}),
        ] {
            assert_eq!(
                run(serde_json::to_vec(&request).unwrap().as_slice())
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
        assert_eq!(
            run(io::repeat(b' ').take((MAX_REQUEST + 1) as u64))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }
}
