//! Offline contributor review grouping. This cannot approve or suppress a finding.
use serde::Deserialize;
use serde_json::{json, Value};

pub(crate) const COMMAND: &str = "scanner-contributor-review";
pub(crate) const FEATURE: &str = "native-scanner-contributor-review-v1";
const SCHEMA: &str = "guard.scanner-contributor-review.v1";
const MAX_ROWS: usize = 4096;
const MAX_WIRE: usize = 512 * 1024;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    rows: Vec<[u32; 12]>,
}

pub(crate) fn project(bytes: &[u8]) -> Result<Value, String> {
    if bytes.len() > MAX_WIRE {
        return Err("invalid contributor review request".into());
    }
    let request: Request =
        serde_json::from_slice(bytes).map_err(|_| "invalid contributor review request")?;
    if request.schema != SCHEMA || request.rows.len() > MAX_ROWS {
        return Err("invalid contributor review request".into());
    }
    let mut ordered: Vec<_> = request.rows.iter().enumerate().collect();
    // Ordinals break ties without exposing the corresponding original values.
    ordered.sort_unstable_by_key(|&(ordinal, ranks)| (*ranks, ordinal));
    let groups: Vec<Vec<usize>> = ordered
        .chunk_by(|left, right| left.1 == right.1)
        .map(|members| members.iter().map(|&(ordinal, _)| ordinal).collect())
        .collect();
    Ok(json!({ "schema": SCHEMA, "groups": groups }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_and_sorts_only_numeric_evidence_ranks() {
        let bytes = serde_json::to_vec(&json!({
            "schema": SCHEMA, "rows": vec![[5; 12], [4; 12], [5; 12]],
        }))
        .unwrap();
        let response = project(&bytes).unwrap();
        assert_eq!(response["groups"], json!([[1], [0, 2]]));
        assert_eq!(response.as_object().unwrap().len(), 2);
    }

    #[test]
    fn invalid_request_never_returns_a_report() {
        for bad in [
            br#"{"schema":"guard.scanner-contributor-review.v1","rows":[["file"]]}"#.as_slice(),
            br#"{"schema":"guard.scanner-contributor-review.v1","rows":[],"private":"some text"}"#,
            br#"{"schema":"guard.scanner-contributor-review.v1","rows":[[1,2]]}"#,
        ] {
            assert!(project(bad).is_err());
        }
    }
}
