//! Score normalized Cisco analyzer coverage and severity facts; never accept finding text.
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
pub(crate) const COMMAND: &str = "scanner-cisco-security";
pub(crate) const FEATURE: &str = "native-scanner-cisco-security-v1";
const SCHEMA: &str = "guard.scanner-cisco-security.v1";
const INVALID: &str = "invalid Cisco security facts";
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Facts {
    kind: String,
    status: String,
    required: bool,
    scanned: i64,
    skipped: i64,
    gaps: bool,
    total: i64,
    ranks: Vec<u8>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    facts: Facts,
}
pub(crate) fn project(bytes: &[u8]) -> Result<Value, String> {
    let request: Request = serde_json::from_slice(bytes).map_err(|_| INVALID.to_owned())?;
    let f = request.facts;
    if request.schema != SCHEMA
        || !matches!(f.kind.as_str(), "skill" | "mcp")
        || !matches!(
            f.status.as_str(),
            "enabled" | "skipped" | "unavailable" | "failed" | "timed_out"
        )
        || f.skipped < 0
        || f.ranks.len() > 2048
        || f.ranks.iter().any(|r| !(1..=5).contains(r))
    {
        return Err(INVALID.into());
    }
    let skill = f.kind == "skill";
    let enabled = f.status == "enabled";
    let completed = f.scanned > 0 && f.skipped == 0 && !f.gaps;
    let elevated: Vec<_> = f
        .ranks
        .iter()
        .enumerate()
        .filter_map(|(i, r)| (*r >= 3).then_some(i))
        .collect();
    let severity = elevated.iter().map(|i| f.ranks[*i]).max();
    let a = if enabled {
        "available"
    } else if f.status == "skipped" {
        "availability_na"
    } else if f.required || (skill && matches!(f.status.as_str(), "failed" | "timed_out")) {
        "availability_failed"
    } else {
        "availability_na"
    };
    let b = if !enabled && (skill || (f.skipped == 0 && !f.gaps)) {
        "finding_na"
    } else if !elevated.is_empty() {
        "elevated"
    } else if !completed {
        "incomplete"
    } else if f.total != 0 {
        "advisory"
    } else {
        "clean"
    };
    let c = if !enabled {
        "analysis_na"
    } else if skill && f.skipped > 0 {
        "skipped"
    } else if skill && f.gaps {
        "gaps"
    } else if f.scanned > 0 {
        "analyzed"
    } else {
        "empty"
    };
    Ok(
        json!({"schema":SCHEMA,"request_sha256":format!("{:x}",Sha256::digest(bytes)),"projection":{"states":[a,b,c],"elevated":elevated,"severity":severity,"completed":completed}}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn skill_and_mcp_preserve_different_failed_coverage_rules() {
        let mut request = json!({"schema":SCHEMA,"facts":{"kind":"skill","status":"failed","required":false,"scanned":0,"skipped":1,"gaps":false,"total":2,"ranks":[2,4]}});
        let skill = project(request.to_string().as_bytes()).unwrap();
        assert_eq!(
            skill["projection"]["states"],
            json!(["availability_failed", "finding_na", "analysis_na"])
        );
        request["facts"]["kind"] = json!("mcp");
        let mcp = project(request.to_string().as_bytes()).unwrap();
        assert_eq!(
            mcp["projection"]["states"],
            json!(["availability_na", "elevated", "analysis_na"])
        );
        assert_eq!(mcp["projection"]["elevated"], json!([1]));
        assert_eq!(mcp["projection"]["severity"], 4);
    }
    #[test]
    fn rejects_unknown_states_and_invalid_ranks() {
        let mut request = json!({"schema":SCHEMA,"facts":{"kind":"mcp","status":"enabled","required":true,"scanned":1,"skipped":0,"gaps":false,"total":1,"ranks":[6]}});
        assert!(project(request.to_string().as_bytes()).is_err());
        request["facts"]["ranks"] = json!([5]);
        request["facts"]["status"] = json!("unknown");
        assert!(project(request.to_string().as_bytes()).is_err());
    }
}
