//! Summarize two local scans. This projection confers no release or score authority.
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub(crate) const FEATURE: &str = "native-scanner-release-scans-v1";
pub(crate) const COMMAND: &str = "scanner-release-scans";
const SCHEMA: &str = "guard.scanner-release-scans.v1";
const INVALID: &str = "invalid release scans";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    schema: String,
    previous: Scan,
    current: Scan,
    checked: i64,
    expires: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scan {
    revision: String,
    snapshot: String,
    coverage: String,
    packages: String,
    targets: u32,
    applicable: u32,
    completed: u32,
    points: u32,
    gaps: u32,
    incomplete: u32,
    skipped: u32,
    findings: Vec<(String, Severity)>,
}

#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

fn digest(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

impl Scan {
    fn valid(&self) -> bool {
        digest(&self.revision, 40)
            && [&self.snapshot, &self.coverage, &self.packages]
                .iter()
                .all(|s| digest(s, 64))
            && self.completed <= self.applicable
            && self.findings.iter().all(|(key, _)| digest(key, 64))
    }

    fn complete(&self) -> bool {
        self.targets > 0
            && self.points > 0
            && self.applicable > 0
            && self.applicable == self.completed
            && self.gaps == 0
            && self.incomplete == 0
            && self.skipped == 0
    }
}

fn compare(pair: Pair, now: i64) -> Result<Value, String> {
    let (old, new) = (pair.previous, pair.current);
    if pair.schema != SCHEMA
        || pair.checked <= 0
        || pair.checked > now
        || pair.checked.checked_add(86400) != Some(pair.expires)
        || pair.expires <= now
        || !old.valid()
        || !new.valid()
        || old.revision == new.revision
    {
        return Err(INVALID.into());
    }
    let reason = if !old.complete() || !new.complete() {
        Some("incomplete_scan")
    } else if old.packages != new.packages || old.targets != new.targets {
        Some("package_scope_changed")
    } else if old.coverage != new.coverage
        || old.applicable != new.applicable
        || old.points != new.points
    {
        Some("checks_changed")
    } else {
        None
    };
    if let Some(reason) = reason {
        return Ok(json!({"schema":SCHEMA,"status":"unknown","reason":reason}));
    }
    // Count duplicate findings, without disclosing paths or detector messages.
    let mut counts = BTreeMap::new();
    for finding in &old.findings {
        *counts.entry(finding).or_insert(0usize) += 1;
    }
    let mut retained = 0;
    let mut added_severe = 0;
    for finding in &new.findings {
        let count = counts.entry(finding).or_default();
        if *count > 0 {
            *count -= 1;
            retained += 1;
        } else if finding.1 >= Severity::High {
            added_severe += 1;
        }
    }
    Ok(
        json!({"schema":SCHEMA, "status":"compared", "profile":"static",
        "previousRevision":old.revision,"currentRevision":new.revision,
        "previousSnapshotSha256":old.snapshot,"currentSnapshotSha256":new.snapshot,
        "coverageFingerprint":new.coverage,"packageScopeSha256":new.packages,
        "checks":new.completed,"retained":retained,"new":new.findings.len()-retained,
        "newHighOrCritical":added_severe,"noLongerObserved":old.findings.len()-retained,
        "expiresAt":pair.expires}),
    )
}

pub(crate) fn project(bytes: &[u8]) -> Result<Value, String> {
    if bytes.len() > 262144 {
        return Err(INVALID.into());
    }
    compare(
        serde_json::from_slice(bytes).map_err(|_| INVALID)?,
        chrono::Utc::now().timestamp(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> Value {
        let mut scan = json!({"revision":"1".repeat(40),"snapshot":"2".repeat(64),
            "coverage":"3".repeat(64),"packages":"4".repeat(64),"targets":1,"applicable":3,
            "completed":3,"points":10,"gaps":0,"incomplete":0,"skipped":0,
            "findings":[["a".repeat(64),"low"],["a".repeat(64),"low"]]});
        let previous = scan.clone();
        scan["revision"] = json!("b".repeat(40));
        scan["snapshot"] = json!("c".repeat(64));
        scan["findings"][1][1] = json!("critical");
        json!({"schema":SCHEMA,"checked":10,"expires":86410,"previous":previous,"current":scan})
    }

    fn run(value: Value, now: i64) -> Result<Value, String> {
        compare(serde_json::from_value(value).unwrap(), now)
    }

    #[test]
    fn counts_duplicates_and_severity_changes_without_exposing_keys() {
        let out = run(input(), 10).unwrap();
        for key in ["retained", "new", "newHighOrCritical", "noLongerObserved"] {
            assert_eq!(out[key], 1);
        }
        assert!(!out.to_string().contains(&"a".repeat(64)));
    }

    #[test]
    fn no_delta_across_gaps_or_mismatched_scope() {
        for side in ["previous", "current"] {
            for (key, replacement) in [
                ("coverage", json!("d".repeat(64))),
                ("packages", json!("d".repeat(64))),
                ("targets", json!(0)),
                ("completed", json!(2)),
                ("skipped", json!(1)),
                ("gaps", json!(1)),
                ("incomplete", json!(1)),
                ("points", json!(0)),
            ] {
                let mut value = input();
                value[side][key] = replacement;
                let out = run(value, 11).unwrap();
                assert_eq!(out["status"], "unknown");
                assert!(out.get("noLongerObserved").is_none());
            }
        }
    }

    #[test]
    fn rejects_wrong_time_revision_and_unexpected_fields() {
        assert!(run(input(), 9).is_err());
        assert!(run(input(), 86410).is_err());
        let mut value = input();
        value["current"]["revision"] = value["previous"]["revision"].clone();
        assert!(run(value.clone(), 11).is_err());
        value["score"] = json!(100);
        assert!(serde_json::from_value::<Pair>(value).is_err());
    }
}
