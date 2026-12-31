//! Report-only projection of stable public rule guidance from the packaged contract.
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, sync::OnceLock};

pub(crate) const COMMAND: &str = "scanner-rule-guidance";
pub(crate) const FEATURE: &str = "native-scanner-rule-guidance-v1";
const INVALID: &str = "invalid scanner rule guidance request";
const TABLE: &str = include_str!(
    "../../../../src/codex_plugin_scanner/guard/contracts/data/scanner/rule-guidance.v1.json"
);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Guidance {
    schema: String,
    docs_root: String,
    published: BTreeMap<String, String>,
    package: BTreeMap<String, (String, String, String)>,
    analyzer: BTreeMap<String, (String, String, String, String)>,
    specs: BTreeMap<String, (String, String, String, bool)>,
    verification: Vec<VerificationRow>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerificationRow {
    rule_id: String,
    sha256: String,
    source: String,
    docs: String,
    fixable: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    rubric_sha256: String,
    rules: Vec<String>,
}

fn table() -> Result<&'static Guidance, String> {
    static TABLE_DATA: OnceLock<Result<Guidance, String>> = OnceLock::new();
    TABLE_DATA
        .get_or_init(|| {
            let data: Guidance = serde_json::from_str(TABLE).map_err(|_| INVALID.to_owned())?;
            if data.schema != "guard.scanner-rule-guidance.v1" {
                return Err(INVALID.to_owned());
            }
            for pair in data.verification.windows(2) {
                if pair[0].rule_id >= pair[1].rule_id {
                    return Err(INVALID.to_owned());
                }
            }
            Ok(data)
        })
        .as_ref()
        .map_err(Clone::clone)
}

fn row(rule: &str, table: &Guidance) -> Result<(Value, &'static str), String> {
    if let Some((safe, dangerous, docs, fixable)) = table.specs.get(rule) {
        return Ok((json!([rule, safe, dangerous, docs, fixable]), "spec"));
    }
    let (safe, dangerous, section, source) =
        if let Some((section, safe, dangerous)) = table.package.get(rule) {
            (safe, dangerous, section.as_str(), "package")
        } else if let Some((_, _, safe, dangerous)) = table.analyzer.get(rule) {
            (safe, dangerous, "analyzer-findings", "analyzer")
        } else {
            return Err(INVALID.to_owned());
        };
    let docs = if let Some(slug) = table.published.get(rule) {
        format!("{}/{}.md", table.docs_root, slug)
    } else {
        format!("{}/README.md#{}", table.docs_root, section)
    };
    Ok((json!([rule, safe, dangerous, docs, false]), source))
}

pub(crate) fn run(bytes: &[u8]) -> Result<Value, String> {
    if bytes.len() > 64 * 1024 {
        return Err(INVALID.to_owned());
    }
    let request: Request = serde_json::from_slice(bytes).map_err(|_| INVALID.to_owned())?;
    if request.schema != "guard.scanner-guidance-request.v1"
        || request.rubric_sha256 != format!("{:x}", Sha256::digest(TABLE.as_bytes()))
        || request.rules.is_empty()
        || request.rules.len() > 1024
        || request.rules.windows(2).any(|pair| pair[0] >= pair[1])
    {
        return Err(INVALID.to_owned());
    }
    let table = table()?;
    let rows = request
        .rules
        .iter()
        .map(|rule| {
            let (projected, source) = row(rule, table)?;
            let encoded = serde_json::to_vec(&projected).map_err(|_| INVALID.to_owned())?;
            let digest = format!("{:x}", Sha256::digest(encoded));
            let index = table
                .verification
                .binary_search_by(|entry| entry.rule_id.as_str().cmp(rule.as_str()))
                .map_err(|_| INVALID.to_owned())?;
            let expected = &table.verification[index];
            let docs = format!("{}/{}", table.docs_root, expected.docs);
            if expected.sha256 != digest
                || expected.source != source
                || projected[3].as_str() != Some(docs.as_str())
                || projected[4].as_bool() != Some(expected.fixable)
            {
                return Err(INVALID.to_owned());
            }
            Ok(projected)
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok(
        json!({"schema":"guard.scanner-guidance-result.v1","request_sha256":format!("{:x}",Sha256::digest(bytes)),"rows":rows}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_public_rule_table_round_trip() {
        use std::collections::BTreeSet;
        let table = table().unwrap();
        let rules: BTreeSet<_> = table
            .package
            .keys()
            .chain(table.analyzer.keys())
            .chain(table.specs.keys())
            .collect();
        assert_eq!(table.verification.len(), rules.len());
        let request = serde_json::to_vec(&json!({"schema":"guard.scanner-guidance-request.v1",
            "rubric_sha256":format!("{:x}",Sha256::digest(TABLE.as_bytes())),"rules":rules}))
        .unwrap();
        let projected = run(&request).unwrap();
        assert_eq!(projected["rows"].as_array().unwrap().len(), rules.len());
        assert_eq!(
            projected["request_sha256"],
            format!("{:x}", Sha256::digest(&request))
        );
    }

    #[test]
    fn unknown_and_duplicate_ids_are_refused() {
        for rules in [
            json!(["synthetic-unknown"]),
            json!(["README_MISSING", "README_MISSING"]),
        ] {
            let request = serde_json::to_vec(&json!({"schema":"guard.scanner-guidance-request.v1",
                "rubric_sha256":format!("{:x}",Sha256::digest(TABLE.as_bytes())),"rules":rules}))
            .unwrap();
            assert!(run(&request).is_err());
        }
    }
}
