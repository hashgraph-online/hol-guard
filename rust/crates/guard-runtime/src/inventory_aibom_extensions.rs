//! Ordered metadata projection for the stored AIBOM report.
//!
//! Keep values on the inventory export redactor's ordered JSON path. Converting
//! a whole object to serde_json first changes which nested member wins when
//! distinct keys are redacted to identical display text.

use guard_command::inventory_contract::AIBOM_METADATA_KEYS;

use super::{dumps, parse, safe_json, PyVal, ERR_INVALID};

/// Extract the same allowed extensions and fallback source links as the
/// Python inventory report, without opening local paths or adding trust claims.
pub(crate) fn extract(metadata: &str) -> Result<String, &'static str> {
    let (metadata, mapped) = parse(metadata)?;
    let fields = metadata.as_dict().ok_or(ERR_INVALID)?;
    let mut extensions = Vec::new();
    for &name in AIBOM_METADATA_KEYS {
        if let Some((_, value)) = fields.iter().find(|(key, _)| key == name) {
            extensions.push((name.to_owned(), safe_json(value, "", false)));
        }
    }
    if !extensions.iter().any(|(key, _)| key == "sourceLinks") {
        if let Some((_, value @ PyVal::Dict(_))) =
            extensions.iter().find(|(key, _)| key == "sourceOfTruth")
        {
            extensions.push((
                "sourceLinks".to_owned(),
                PyVal::List(vec![safe_json(value, "", false)]),
            ));
        }
    }
    let mut encoded = String::new();
    dumps(&PyVal::Dict(extensions), false, mapped, &mut encoded);
    Ok(encoded)
}

#[test]
fn aibom_extensions_keep_only_allowed_values_and_existing_links() {
    assert_eq!(
        extract(
            r#"{"unused":"local-note","sourceOfTruth":{"label":"fixture"},"sourceLinks":[],"versionInfo":null}"#
        ),
        Ok(
            r#"{"sourceLinks":[],"sourceOfTruth":{"label":"fixture"},"versionInfo":null}"#
                .to_owned()
        ),
    );
    assert_eq!(
        extract(r#"{"sourceOfTruth":"fixture","artifactType":"skill_file"}"#),
        Ok(r#"{"sourceOfTruth":"fixture"}"#.to_owned()),
    );
    assert_eq!(
        extract(r#"{"artifactType":"skill_file"}"#),
        Ok("{}".to_owned())
    );
    assert_eq!(extract(r#"[]"#), Err(ERR_INVALID));
}

#[test]
fn aibom_extensions_keep_redactor_order_and_synthesize_links_from_redacted_value() {
    // Serde's sorted map iteration would reverse which synthetic key wins.
    let meta = r#"{"sourceOfTruth":{"sk-two":"first","keep":"ordinary","sk-one":"last"}}"#;
    assert_eq!(
        extract(meta).unwrap(),
        r#"{"sourceOfTruth":{"[REDACTED]":"last","keep":"ordinary"},"sourceLinks":[{"[REDACTED]":"last","keep":"ordinary"}]}"#,
    );
    assert_eq!(
        extract(r#"{"versionInfo":{"label":"\ud800"}}"#).unwrap(),
        r#"{"versionInfo":{"label":"\ud800"}}"#
    );
}
