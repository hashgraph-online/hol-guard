//! Deterministic release SBOM component admission over numeric identities only.
use std::collections::{BTreeMap, HashSet};

use serde::Deserialize;
use serde_json::{json, Value};

pub(crate) const COMMAND: &str = "release-sbom-admission";
pub(crate) const FEATURE: &str = "native-release-sbom-admission-v1";
const SCHEMA: &str = "guard.release-sbom-admission.v1";
const MAX_ROWS: usize = 32_768;
const MAX_CAP: usize = 50_000;
const MAX_WIRE: usize = 2 * 1024 * 1024;
type Winner = (u32, u32);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    start: u32,
    cap: usize,
    prior: Vec<Winner>,
    rows: Vec<(u32, bool, bool)>,
}

pub(crate) fn project(input: &[u8]) -> Result<Value, String> {
    if input.len() > MAX_WIRE {
        return Err("invalid release SBOM admission request".into());
    }
    let frame: Request =
        serde_json::from_slice(input).map_err(|_| "invalid release SBOM admission request")?;
    if frame.schema != SCHEMA
        || frame.cap > MAX_CAP
        || frame.prior.len() > frame.cap
        || frame.rows.len() > MAX_ROWS
        || frame.start.checked_add(frame.rows.len() as u32).is_none()
        || frame.prior.windows(2).any(|pair| pair[0].0 >= pair[1].0)
    {
        return Err("invalid release SBOM admission request".into());
    }
    let mut seen = HashSet::new();
    if frame
        .prior
        .iter()
        .any(|&(_, ordinal)| ordinal >= frame.start || !seen.insert(ordinal))
    {
        return Err("invalid release SBOM admission prior rows".into());
    }
    let mut winners: BTreeMap<_, _> = frame.prior.into_iter().collect();
    for (offset, (rank, unversioned_launcher, locked_name)) in frame.rows.into_iter().enumerate() {
        if unversioned_launcher && locked_name {
            continue;
        }
        winners.entry(rank).or_insert(frame.start + offset as u32);
        if winners.len() > frame.cap {
            break;
        }
    }
    let oversize = winners.len() > frame.cap;
    let winners: Vec<Winner> = winners.into_iter().collect();
    Ok(json!({ "schema": SCHEMA, "oversize": oversize, "winners": winners }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(prior: Value, start: u32, cap: usize, rows: Value) -> Value {
        let bytes = serde_json::to_vec(&json!({
            "schema": SCHEMA, "start": start, "cap": cap, "prior": prior, "rows": rows,
        }))
        .unwrap();
        project(&bytes).unwrap()
    }

    #[test]
    fn filters_only_unpinned_launchers_and_preserves_first_rank_representative() {
        let first = frame(
            json!([]),
            0,
            3,
            json!([[8, false, true], [8, false, true], [2, true, true]]),
        );
        assert_eq!(first["winners"], json!([[8, 0]]));
        let second = frame(
            first["winners"].clone(),
            3,
            3,
            json!([[8, false, false], [1, false, true], [3, true, false]]),
        );
        assert_eq!(second["winners"], json!([[1, 4], [3, 5], [8, 0]]));
        assert_eq!(second["oversize"], false);
        let third = frame(second["winners"].clone(), 6, 3, json!([[0, false, false]]));
        assert_eq!(third["winners"], json!([[0, 6], [1, 4], [3, 5], [8, 0]]));
        assert_eq!(third["oversize"], true);
    }

    #[test]
    fn rejects_private_fields_and_invalid_accumulators() {
        for bytes in [
            br#"{"schema":"guard.release-sbom-admission.v1","start":0,"cap":2,"prior":[],"rows":[],"url":"unused"}"#.as_slice(),
            br#"{"schema":"guard.release-sbom-admission.v1","start":1,"cap":2,"prior":[[0,0],[1,0]],"rows":[]}"#,
            br#"{"schema":"guard.release-sbom-admission.v1","start":1,"cap":2,"prior":[[0,1]],"rows":[]}"#,
        ] {
            assert!(project(bytes).is_err());
        }
    }
}
