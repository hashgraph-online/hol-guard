//! Canonical, opt-in scanner CI report projection. No file, token, or network access.

use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub(crate) const COMMAND: &str = "scanner-ci-report";
pub(crate) const FEATURE: &str = "native-scanner-ci-report-v1";
const SCHEMA: &str = "hol.plugin-ci-report.v1";
const REQUEST_SCHEMA: &str = "guard.scanner-ci-report.v1";
const AUDIENCE_PREFIX: &str = "hol-plugin-ci-report:";
const LIMIT: usize = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    schema: String,
    repository: String,
    commit_sha: String,
    workflow_run_id: String,
    scanner_version: String,
    plugin_dir: String,
    score: Option<i64>,
    grade: Option<String>,
    max_severity: Option<String>,
    findings: Findings,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Findings {
    critical: i64,
    high: i64,
    medium: i64,
    low: i64,
    info: i64,
}

fn public_folder(input: &str) -> String {
    // Python str.strip() includes the four information separators as whitespace.
    let raw =
        input.trim_matches(|c: char| c.is_whitespace() || ('\u{001c}'..='\u{001f}').contains(&c));
    let bytes = raw.as_bytes();
    if raw.starts_with(['/', '\\'])
        || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
    {
        return String::new();
    }
    let normalized = raw.replace('\\', "/");
    let mut candidate = normalized.trim_matches('/');
    while let Some(rest) = candidate.strip_prefix("./") {
        candidate = rest;
    }
    if !candidate.is_ascii() || candidate.len() > 200 {
        return String::new();
    }
    // Python's existing terminal $ pattern also accepts a final LF before
    // the end. It can appear after closing slashes are stripped.
    let matched = candidate.strip_suffix('\n').unwrap_or(candidate);
    if matched.split('/').any(|part| {
        part.is_empty()
            || !part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    }) || candidate.split('/').any(|part| matches!(part, "." | ".."))
    {
        return String::new();
    }
    candidate.to_owned()
}

pub(crate) fn project(request: &[u8]) -> Result<Value, String> {
    if request.len() > LIMIT {
        return Err("scanner_ci_report_request_exceeds_limit".to_owned());
    }
    let report: Report =
        serde_json::from_slice(request).map_err(|_| "scanner_ci_report_invalid".to_owned())?;
    if report.schema != REQUEST_SCHEMA {
        return Err("scanner_ci_report_invalid".to_owned());
    }
    let body = json!({
        "schema": SCHEMA,
        "repository": report.repository,
        "commit_sha": report.commit_sha,
        "workflow_run_id": report.workflow_run_id,
        "scanner_version": report.scanner_version,
        "plugin_path": public_folder(&report.plugin_dir),
        "score": report.score,
        "grade": report.grade,
        "max_severity": report.max_severity,
        "findings": {
            "critical": report.findings.critical,
            "high": report.findings.high,
            "medium": report.findings.medium,
            "low": report.findings.low,
            "info": report.findings.info,
        },
    });
    let mut encoded = Vec::new();
    guard_contracts::write_canonical_json_with_limit(
        &body,
        &mut encoded,
        LIMIT,
        "scanner_ci_report_response_exceeds_limit",
    )?;
    let body = String::from_utf8(encoded).map_err(|_| "scanner_ci_report_invalid".to_owned())?;
    let audience = format!("{AUDIENCE_PREFIX}{:x}", Sha256::digest(body.as_bytes()));
    Ok(json!({"schema": REQUEST_SCHEMA, "body": body, "audience": audience}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_projection_matches_public_shape() {
        for (raw, expected) in [
            ("./fixtures/catalog/", "fixtures/catalog"),
            ("nested\\fixture", "nested/fixture"),
            ("\u{001c}./nested/active\u{001f}", "nested/active"),
            ("/fixture/private", ""),
            ("\\\\example\\catalog", ""),
            ("d:fixture", ""),
            ("a/../fixture", ""),
            ("a//fixture", ""),
            ("catalog/é", ""),
            ("fixture\n/", "fixture\n"),
        ] {
            assert_eq!(public_folder(raw), expected);
        }
    }

    #[test]
    fn bytes_and_audience_are_bound_to_the_same_canonical_body() {
        let request = json!({
            "schema": REQUEST_SCHEMA,
            "repository": "catalog/demo",
            "commit_sha": "abc",
            "workflow_run_id": "42",
            "scanner_version": "1.0",
            "plugin_dir": "./fixture",
            "score": null,
            "grade": "🧭",
            "max_severity": null,
            "findings": {"critical": 0, "high": 0, "medium": 0, "low": 1, "info": 2},
        });
        let result = project(request.to_string().as_bytes()).unwrap();
        let body = result["body"].as_str().unwrap();
        assert_eq!(
            body,
            r#"{"commit_sha":"abc","findings":{"critical":0,"high":0,"info":2,"low":1,"medium":0},"grade":"\ud83e\udded","max_severity":null,"plugin_path":"fixture","repository":"catalog/demo","scanner_version":"1.0","schema":"hol.plugin-ci-report.v1","score":null,"workflow_run_id":"42"}"#
        );
        assert_eq!(
            result["audience"],
            format!("hol-plugin-ci-report:{:x}", Sha256::digest(body.as_bytes()))
        );
    }

    #[test]
    fn out_of_contract_requests_never_return_a_report() {
        assert!(project(br#"{"unexpected":"fixture"}"#).is_err());
        assert!(project(&vec![b' '; LIMIT + 1]).is_err());
    }
}
