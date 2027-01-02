//! One bounded request to the selected scanner runtime for an observed ecosystem category.
use std::io::{self, Read};

use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

#[path = "scanner_category_best_practices.rs"]
mod best_practices;
#[path = "scanner_category_operational_security.rs"]
mod operational_security;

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
#[path = "scanner_category_opencode.rs"]
mod opencode;

#[path = "scanner_category_page.rs"]
mod category_page;
#[path = "scanner_category_compact_claude.rs"]
mod compact_claude;
#[path = "scanner_category_compact_other.rs"]
mod compact_other;
pub(crate) const COMMAND: &str = "scanner-category-validation";
pub(crate) const PAGE_COMMAND: &str = "scanner-category-validation-page";
pub(crate) const PAGE_FEATURE: &str = "native-scanner-category-page-v2";
pub(crate) fn is_command(command: &str) -> bool {
    matches!(command, COMMAND | PAGE_COMMAND)
}
pub(crate) fn run_command(command: &str, reader: impl Read) -> io::Result<Vec<u8>> {
    match command {
        COMMAND => run(reader),
        PAGE_COMMAND => run_page(reader),
        _ => Err(invalid("unknown scanner category command")),
    }
}
pub(crate) const BEST_PRACTICES_FEATURE: &str = "native-scanner-best-practices-category-v1";
pub(crate) const OPERATIONAL_SECURITY_FEATURE: &str =
    "native-scanner-operational-security-category-v1";
pub(crate) const HYGIENE_BATCH_FEATURE: &str = "native-scanner-codex-hygiene-category-v1";
pub(crate) const CLAUDE_FEATURE: &str = "native-scanner-claude-category-v1";
pub(crate) const GEMINI_FEATURE: &str = "native-scanner-gemini-category-v1";
pub(crate) const MARKETPLACE_FEATURE: &str = "native-scanner-marketplace-category-v1";
pub(crate) const KIMI_FEATURE: &str = "native-scanner-kimi-category-v1";
pub(crate) const OPENCODE_FEATURE: &str = "native-scanner-opencode-category-v1";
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HygieneBatch {
    operational: Value,
    operational_slots: usize,
    best: Value,
    best_slots: usize,
}

fn hygiene_batch(facts: Value, slots: usize) -> Result<Value, &'static str> {
    const INVALID: &str = "invalid Codex hygiene batch";
    let facts: HygieneBatch = serde_json::from_value(facts).map_err(|_| INVALID)?;
    if facts.operational_slots.checked_add(facts.best_slots) != Some(slots) {
        return Err(INVALID);
    }
    let Value::Array(mut operational) =
        operational_security::evaluate(facts.operational, facts.operational_slots)?
    else {
        return Err(INVALID);
    };
    let Value::Array(best) =
        best_practices::evaluate_at(facts.best, facts.best_slots, facts.operational_slots)?
    else {
        return Err(INVALID);
    };
    operational.extend(best);
    Ok(Value::Array(operational))
}

fn slot(index: usize) -> String {
    format!("__hol_scanner_slot_{index}__")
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
        "codex-hygiene" => hygiene_batch(request.facts, request.slot_count),
        "best-practices" => best_practices::evaluate(request.facts, request.slot_count),
        "operational-security" => operational_security::evaluate(request.facts, request.slot_count),
        "claude" => claude::evaluate(request.facts, request.slot_count),
        "gemini" => gemini::evaluate(request.facts, request.slot_count),
        "marketplace" => marketplace::evaluate(request.facts, request.slot_count),
        "opencode" => opencode::evaluate(request.facts, request.slot_count),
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

// Compact observations are bounded independently from the legacy request.
// Page intervals transport all findings without weakening the result cap.
const MAX_PAGE_REQUEST: usize = 4 * 1024 * 1024;
const MAX_PAGE_FACTS: usize = 200_000;
const PAGE_REQUEST_SCHEMA: &str = "guard-scanner-category-page-request.v2";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PagedRequest {
    schema: String,
    category: String,
    slot_count: usize,
    facts: Value,
    start: usize,
}

pub(crate) fn run_page(reader: impl Read) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take((MAX_PAGE_REQUEST + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_PAGE_REQUEST {
        return Err(invalid("scanner category page input too large"));
    }
    let request: PagedRequest = serde_json::from_slice(&bytes)?;
    if request.schema != PAGE_REQUEST_SCHEMA || request.slot_count > MAX_PAGE_FACTS + 4 {
        return Err(invalid("invalid scanner category page"));
    }
    let checks = match request.category.as_str() {
        "claude" => claude::evaluate_bounded(
            compact_claude::expand(request.facts).map_err(invalid)?,
            request.slot_count,
            32768,
            MAX_PAGE_FACTS,
        ),
        "gemini" => gemini::evaluate_bounded(
            compact_other::gemini(request.facts).map_err(invalid)?,
            request.slot_count,
            MAX_PAGE_FACTS,
            MAX_PAGE_FACTS,
        ),
        "marketplace" => marketplace::evaluate_bounded(
            compact_other::marketplace(request.facts).map_err(invalid)?,
            request.slot_count,
            MAX_PAGE_FACTS,
        ),
        "claude-shared-chunk" => claude::shared_chunk(
            compact_claude::expand(request.facts).map_err(invalid)?,
            request.slot_count,
        ),
        "claude-shared-summary" => {
            claude::shared_summary(request.facts).map(|row| json!([{"summary":row,"findings":[]}]))
        }
        "claude-package-chunk" => {
            claude::package_chunk(request.facts, request.slot_count).map(|row| json!([row]))
        }
        "claude-package-summary" => claude::package_summary(request.facts).map(|row| json!([row])),
        "gemini-chunk" => gemini::chunk(request.facts, request.slot_count).map(|row| json!([row])),
        "gemini-summary" => {
            gemini::summary(request.facts, request.slot_count).map(|row| json!([row]))
        }
        "marketplace-chunk" => {
            marketplace::chunk(request.facts, request.slot_count).map(|row| json!([row]))
        }
        "marketplace-summary" => {
            marketplace::summary(request.facts).map(|row| json!([{"summary":row,"findings":[]}]))
        }
        _ => return Err(invalid("unknown scanner category page")),
    }
    .map_err(invalid)?;
    let digest = format!("{:x}", Sha256::digest(&bytes));
    category_page::page(&checks, &request.category, &digest, request.start).map_err(invalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_dispatcher_routes_all_claude_slices_and_summaries() {
        let package = json!({"manifest_location":0,"marketplace_location":1,"marketplace":false,
            "exists":true,"name_nonempty_text":true,"version_shape":"absent","entry_suffix":null,"entry":null,
            "root_strict_present":false,"plugins_strict":null,"paths":[],"components":null});
        let compact = json!({"shared":true,"packages":[{
            "paths":"","manifest_location":0,"marketplace_location":1,"marketplace":false,
            "exists":true,"name_nonempty_text":true,"version_shape":"absent","entry_suffix":null,
            "entry":null,"root_strict_present":false,"plugins_strict":null,"components":null
        }]});
        let page = |category: &str, facts: Value, slots: usize| {
            let bytes=serde_json::to_vec(&json!({"schema":PAGE_REQUEST_SCHEMA,"category":category,"slot_count":slots,"facts":facts,"start":0})).unwrap();
            let answer: Value =
                serde_json::from_slice(&run_page(bytes.as_slice()).unwrap()).unwrap();
            assert_eq!(answer["category"], category);
            answer
        };
        let shared = page("claude-shared-chunk", compact, 2);
        assert_eq!(shared["headers"][0]["fields"]["chunk_count"], 1);
        let shared_summary = page(
            "claude-shared-summary",
            json!([{"count":1,"failures":0,
            "header":{"name":"Claude manifest exists","passed":true,"points":4,"max_points":4,
            "message":"Claude manifest found","completed":true,"applicable":true}}]),
            0,
        );
        assert_eq!(
            shared_summary["headers"][0]["fields"]["summary"]["count"],
            1
        );
        let single = page(
            "claude-package-chunk",
            json!({"section":"paths","offset":0,
            "input":{"shared":false,"packages":[package]}}),
            2,
        );
        assert_eq!(
            single["headers"][0]["fields"]["name"],
            "Claude custom paths are relative"
        );
        let summary = page(
            "claude-package-summary",
            json!({"section":"paths","findings":0,"completed":true,
            "sample":[],"plugins_present":false}),
            0,
        );
        assert_eq!(summary["headers"][0]["fields"]["points"], 4);
    }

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
    fn combined_hygiene_binds_independent_slot_ranges() {
        let operational_table = include_bytes!(
            "../../../../src/codex_plugin_scanner/guard/contracts/data/scanner/operational-security.v1.json"
        );
        let best_table = include_bytes!(
            "../../../../src/codex_plugin_scanner/guard/contracts/data/scanner/best-practices.v1.json"
        );
        let operational_digest = format!("{:x}", Sha256::digest(operational_table));
        let best_digest = format!("{:x}", Sha256::digest(best_table));
        let operational = json!({"rubric_sha256":operational_digest,"checks":[
            {"check":"actions","state":"fail","completed":true,"issues":[{"kind":"unpinned","path":0,"reference":1,"events":[],"line":7}]},
            {"check":"permissions","state":"pass","completed":true,"issues":[]},
            {"check":"checkout","state":"pass","completed":true,"issues":[]},
            {"check":"dependabot","state":"missing","completed":true,"issues":[{"kind":"dependabot-missing","path":2,"reference":null,"events":[],"line":null}]},
            {"check":"lockfiles","state":"pass","completed":true,"issues":[]},
            {"check":"npm-install","state":"observed","completed":true,"issues":[]}
        ]});
        let best = json!({"rubric_sha256":best_digest,"checks":[
            {"check":"readme","state":"missing","label":null,"issues":[{"path":0,"reason":null}]},
            {"check":"skills","state":"type","label":null,"issues":[]},
            {"check":"frontmatter","state":"invalid","label":null,"issues":[{"path":1,"reason":"file could not be read"}]},
            {"check":"env","state":"pass","label":null,"issues":[]},
            {"check":"ignore","state":"pass","label":null,"issues":[]}
        ]});
        let facts =
            json!({"operational":operational,"operational_slots":3,"best":best,"best_slots":2});
        let result = hygiene_batch(facts.clone(), 5).unwrap();
        let rows = result.as_array().unwrap();
        assert_eq!(rows.len(), 11);
        assert_eq!(
            rows[0]["findings"][0]["file_path"],
            "__hol_scanner_slot_0__"
        );
        assert_eq!(rows[0]["findings"][0]["line_number"], 7);
        assert_eq!(
            rows[6]["findings"][0]["file_path"],
            "__hol_scanner_slot_3__"
        );
        assert_eq!(
            rows[8]["findings"][0]["file_path"],
            "__hol_scanner_slot_4__"
        );
        assert_eq!(rows[8]["completed"], false);
        assert!(hygiene_batch(facts.clone(), 6).is_err());
        let mut crossed = facts;
        crossed["best"]["checks"][0]["issues"][0]["path"] = json!(3);
        assert!(hygiene_batch(crossed, 5).is_err());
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
