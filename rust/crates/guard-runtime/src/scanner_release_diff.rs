//! Deterministic comparison of the portable facts in two scanner reports.

use std::collections::{BTreeMap, BTreeSet};

use serde::{ser::SerializeMap, Deserialize, Serialize, Serializer};

#[path = "scanner_release_task_absence.rs"]
mod task_absence;
#[path = "scanner_release_task_coverage.rs"]
mod task_coverage;
pub(crate) use task_absence::{
    project as task_absence_project, COMMAND as TASK_ABSENCE_COMMAND,
    FEATURE as TASK_ABSENCE_FEATURE,
};

pub(crate) const COMMAND: &str = "scanner-release-diff";
pub(crate) const FEATURE: &str = "native-scanner-release-diff-v1";
pub(crate) const TASK_COVERAGE_FEATURE: &str = task_coverage::FEATURE;
const WIRE_SCHEMA: &str = "guard.scanner-release-diff.v1";
const SCHEMA: &str = "release-diff.v1";
const INVALID: &str = "scanner_release_diff_invalid";
const MAX_WIRE: usize = 512 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    current: Side,
    baseline: Side,
    projection_unavailable: bool,
    task_coverage: Option<task_coverage::TaskCoverage>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Side {
    artifact: Option<Artifact>,
    score_version: Option<String>,
    #[serde(default)]
    coverage_fingerprint: String,
    #[serde(default)]
    has_fingerprint: bool,
    coverage_percent: Option<i64>,
    #[serde(default)]
    findings: Vec<Finding>,
    evidence: Option<Vec<Behavior>>,
    declared: Option<Vec<String>>,
    observed: Option<Vec<String>>,
}

#[derive(Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Artifact {
    source_revision: Option<String>,
    release_version: Option<String>,
    package_digest: Option<String>,
    artifact_kind: Option<String>,
    security_score: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Finding {
    rule: String,
    severity: String,
    path: Option<String>,
    line: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Behavior {
    verified: bool,
    failed: bool,
    redacted: bool,
    receipts: Option<Vec<Option<Receipt>>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    stdio: bool,
    complete: bool,
    not_timed_out: bool,
    redacted: bool,
    tool_capabilities: Option<bool>,
    inventory: Option<String>,
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct FindingChanges {
    new: Vec<Occurrence>,
    resolved: Vec<Occurrence>,
    severity_changed: Vec<SeverityChange>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Occurrence {
    rule_id: String,
    severity: String,
    file_path: Option<String>,
    line_number: Option<i64>,
    count: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SeverityChange {
    rule_id: String,
    file_path: Option<String>,
    line_number: Option<i64>,
    from: Counts,
    to: Counts,
}

#[derive(Serialize)]
struct CapabilityChanges<'a> {
    status: &'static str,
    added: Vec<&'a str>,
    removed: Vec<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Reply<'a> {
    schema_version: &'static str,
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    mcp_tool_inventory: &'static str,
    comparable: bool,
    current: Artifact,
    baseline: Artifact,
    score_change: Option<i64>,
    findings: FindingChanges,
    capabilities: CapabilityChanges<'a>,
    #[serde(rename = "reason", skip_serializing_if = "Option::is_none")]
    task_reason: Option<&'static str>,
}

type FindingKey = (String, Option<String>, Option<i64>);
#[derive(Clone, Default)]
struct Counts(BTreeMap<String, (usize, usize)>);

impl Counts {
    fn record(&mut self, severity: String) {
        let ordinal = self.0.len();
        self.0.entry(severity).or_insert((0, ordinal)).0 += 1;
    }

    fn get(&self, severity: &str) -> Option<&usize> {
        self.0.get(severity).map(|(count, _)| count)
    }
}

impl Serialize for Counts {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // The legacy Python dictionaries reflect first-seen severity order.
        let mut by_ordinal: Vec<_> = self.0.iter().collect();
        by_ordinal.sort_unstable_by_key(|(_, (_, ordinal))| *ordinal);
        let mut map = serializer.serialize_map(Some(by_ordinal.len()))?;
        for (severity, (count, _)) in by_ordinal {
            map.serialize_entry(severity, count)?;
        }
        map.end()
    }
}

fn finding_counts(findings: Vec<Finding>) -> BTreeMap<FindingKey, Counts> {
    let mut result = BTreeMap::<_, Counts>::new();
    for finding in findings {
        result
            .entry((finding.rule, finding.path, finding.line))
            .or_default()
            .record(finding.severity);
    }
    result
}

fn push_occurrences(
    out: &mut Vec<Occurrence>,
    key: &FindingKey,
    counts: Option<&Counts>,
    other: Option<&Counts>,
) {
    let Some(counts) = counts else { return };
    for (severity, (count, _)) in &counts.0 {
        let surplus = count.saturating_sub(
            other
                .and_then(|counts| counts.get(severity))
                .copied()
                .unwrap_or(0),
        );
        if surplus != 0 {
            out.push(Occurrence {
                rule_id: key.0.clone(),
                severity: severity.clone(),
                file_path: key.1.clone(),
                line_number: key.2,
                count: surplus,
            });
        }
    }
}

fn finding_changes(current: Vec<Finding>, baseline: Vec<Finding>) -> FindingChanges {
    let current = finding_counts(current);
    let baseline = finding_counts(baseline);
    let mut diff = FindingChanges::default();
    for key in current
        .keys()
        .chain(baseline.keys())
        .collect::<BTreeSet<_>>()
    {
        let now = current.get(key);
        let old = baseline.get(key);
        if let (Some(now), Some(old)) = (now, old) {
            if now.0.keys().ne(old.0.keys()) {
                diff.severity_changed.push(SeverityChange {
                    rule_id: key.0.clone(),
                    file_path: key.1.clone(),
                    line_number: key.2,
                    from: old.clone(),
                    to: now.clone(),
                });
                continue;
            }
        }
        push_occurrences(&mut diff.new, key, now, old);
        push_occurrences(&mut diff.resolved, key, old, now);
    }
    diff
}

fn discovery_comparable(evidence: Option<&[Behavior]>) -> bool {
    evidence.unwrap_or_default().iter().all(|entry| {
        !entry.failed
            && !entry
                .receipts
                .as_deref()
                .unwrap_or_default()
                .iter()
                .flatten()
                .any(|receipt| receipt.stdio && !receipt.complete)
    })
}

fn tool_inventories(evidence: Option<&[Behavior]>) -> Option<Vec<&str>> {
    let mut values = Vec::new();
    for entry in evidence? {
        if !entry.verified || !entry.redacted {
            return None;
        }
        let receipts = entry
            .receipts
            .as_ref()
            .filter(|receipts| !receipts.is_empty())?;
        for receipt in receipts {
            let receipt = receipt.as_ref()?;
            if !receipt.stdio || !receipt.complete || !receipt.not_timed_out || !receipt.redacted {
                return None;
            }
            match (receipt.tool_capabilities?, receipt.inventory.as_deref()) {
                (false, None) => (),
                (true, Some(value)) if valid_digest(value) => values.push(value),
                _ => return None,
            }
        }
    }
    values.sort_unstable();
    (!values.is_empty()).then_some(values)
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

#[derive(PartialEq, Eq)]
enum CoverageBasis<'a> {
    Fingerprint(&'a str),
    Percent(i64),
}

fn score_basis(side: &Side) -> Option<(&str, CoverageBasis<'_>)> {
    let version = side.score_version.as_deref()?;
    if version
        .trim_matches(|value: char| value.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&value))
        .is_empty()
    {
        return None;
    }
    let basis = if side.has_fingerprint {
        valid_digest(&side.coverage_fingerprint)
            .then_some(CoverageBasis::Fingerprint(&side.coverage_fingerprint))?
    } else {
        CoverageBasis::Percent(
            side.coverage_percent
                .filter(|percent| (0..=100).contains(percent))?,
        )
    };
    Some((version, basis))
}

fn identity_differs(current: &Artifact, baseline: &Artifact) -> bool {
    current.source_revision != baseline.source_revision
        || current.release_version != baseline.release_version
        || current.package_digest != baseline.package_digest
        || current.artifact_kind != baseline.artifact_kind
}

fn unknown_caps() -> CapabilityChanges<'static> {
    CapabilityChanges {
        status: "unknown",
        added: vec![],
        removed: vec![],
    }
}

fn release_diff(mut request: Request) -> Result<Vec<u8>, String> {
    let (Some(mut current), Some(mut baseline)) = (
        request.current.artifact.take(),
        request.baseline.artifact.take(),
    ) else {
        return invalid_report();
    };
    let comparable = current.artifact_kind == baseline.artifact_kind
        && matches!(
            current.artifact_kind.as_deref(),
            Some("plugin" | "repository")
        );
    current.security_score = current
        .security_score
        .filter(|score| (0..=100).contains(score));
    baseline.security_score = baseline
        .security_score
        .filter(|score| (0..=100).contains(score));
    let now_score_basis = score_basis(&request.current);
    let score_change = if comparable
        && now_score_basis.is_some()
        && now_score_basis == score_basis(&request.baseline)
    {
        current
            .security_score
            .zip(baseline.security_score)
            .map(|(now, old)| now - old)
    } else {
        None
    };
    let findings = finding_changes(
        std::mem::take(&mut request.current.findings),
        std::mem::take(&mut request.baseline.findings),
    );
    let has_candidates = request.current.observed.is_some()
        && request.baseline.observed.is_some()
        && discovery_comparable(request.current.evidence.as_deref())
        && discovery_comparable(request.baseline.evidence.as_deref());
    let unavailable = has_candidates && request.projection_unavailable;
    let mut capabilities = unknown_caps();
    if has_candidates {
        if let (Some(now_d), Some(now_o), Some(old_d), Some(old_o)) = (
            &request.current.declared,
            &request.current.observed,
            &request.baseline.declared,
            &request.baseline.observed,
        ) {
            if now_o.is_empty() == old_o.is_empty() {
                let now: BTreeSet<_> = now_d
                    .iter()
                    .chain(now_o.iter())
                    .map(String::as_str)
                    .collect();
                let old: BTreeSet<_> = old_d
                    .iter()
                    .chain(old_o.iter())
                    .map(String::as_str)
                    .collect();
                capabilities = CapabilityChanges {
                    status: "compared",
                    added: now.difference(&old).copied().collect(),
                    removed: old.difference(&now).copied().collect(),
                };
            }
        }
    }
    let mcp_tool_inventory = if comparable && capabilities.status == "compared" {
        match (
            tool_inventories(request.current.evidence.as_deref()),
            tool_inventories(request.baseline.evidence.as_deref()),
        ) {
            (Some(now), Some(old)) if now == old => "unchanged",
            (Some(_), Some(_)) => "changed",
            _ => "unknown",
        }
    } else {
        "unknown"
    };
    let task_unknown = request.task_coverage.as_ref().is_some_and(|coverage| {
        task_coverage::apply(
            &mut capabilities,
            &request.current,
            &request.baseline,
            coverage,
        )
    });
    let changed = !findings.new.is_empty()
        || !findings.resolved.is_empty()
        || !findings.severity_changed.is_empty()
        || !capabilities.added.is_empty()
        || !capabilities.removed.is_empty()
        || mcp_tool_inventory == "changed"
        || score_change.is_some_and(|score| score != 0)
        || identity_differs(&current, &baseline);
    reply_bytes(Reply {
        schema_version: SCHEMA,
        status: if changed {
            "changed"
        } else if unavailable || task_unknown {
            "unknown"
        } else {
            "unchanged"
        },
        reason: unavailable.then_some("capability_projection_unavailable"),
        mcp_tool_inventory,
        comparable,
        current,
        baseline,
        score_change,
        findings,
        capabilities,
        task_reason: (task_unknown && !unavailable).then_some("task_coverage_unavailable"),
    })
}

fn invalid_report() -> Result<Vec<u8>, String> {
    // Keep the historical invalid-envelope field order in the public serialization.
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct InvalidReply {
        schema_version: &'static str,
        status: &'static str,
        comparable: bool,
        current: Artifact,
        baseline: Artifact,
        score_change: Option<i64>,
        findings: FindingChanges,
        capabilities: CapabilityChanges<'static>,
        reason: &'static str,
        mcp_tool_inventory: &'static str,
    }
    reply_bytes(InvalidReply {
        schema_version: SCHEMA,
        status: "unknown",
        comparable: false,
        current: Artifact::default(),
        baseline: Artifact::default(),
        score_change: None,
        findings: FindingChanges::default(),
        capabilities: unknown_caps(),
        reason: "invalid_universal_result",
        mcp_tool_inventory: "unknown",
    })
}

fn reply_bytes<T: Serialize>(reply: T) -> Result<Vec<u8>, String> {
    let output = serde_json::to_vec(&reply).map_err(|_| INVALID.to_owned())?;
    if output.len() >= MAX_WIRE * 3 {
        return Err(INVALID.into());
    }
    Ok(output)
}

pub(crate) fn compare(input: &[u8]) -> Result<Vec<u8>, String> {
    if input.len() > MAX_WIRE {
        return Err(INVALID.into());
    }
    let request: Request = serde_json::from_slice(input).map_err(|_| INVALID.to_owned())?;
    if request.schema != WIRE_SCHEMA {
        return Err(INVALID.into());
    }
    release_diff(request)
}

#[cfg(test)]
#[path = "scanner_release_diff_tests.rs"]
mod tests;
