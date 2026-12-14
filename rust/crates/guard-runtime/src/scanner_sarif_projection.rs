//! Offline SARIF layout projection. Input contains only ordinals and categorical facts.
use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde_json::{json, Value};

pub(crate) const COMMAND: &str = "scanner-sarif-projection";
pub(crate) const FEATURE: &str = "native-scanner-sarif-projection-v1";
const SCHEMA: &str = "guard.scanner-sarif-projection.v1";
const INVALID: &str = "scanner_sarif_projection_request_invalid";
const MAX_ROWS: usize = 2048;
const MAX_WIRE: usize = 512 * 1024;

type Row = (u64, u64, u8, bool, bool, bool);
type Winner = (u64, u8, u64);
type ProjectedRow = (u64, u8, u8, u8);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request<'a> {
    schema: &'a str,
    rows: Vec<Row>,
    prior_winners: Vec<Winner>,
}

pub(crate) fn run(bytes: &[u8]) -> Result<Value, String> {
    project(bytes).map_err(str::to_owned)
}

fn project(bytes: &[u8]) -> Result<Value, &'static str> {
    if bytes.len() > MAX_WIRE {
        return Err(INVALID);
    }
    let request: Request<'_> = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    if request.schema != SCHEMA
        || request.rows.is_empty()
        || request.rows.len() > MAX_ROWS
        || request.prior_winners.len() > request.rows.len()
    {
        return Err(INVALID);
    }
    let first = request.rows[0].0;
    let touched: BTreeSet<_> = request.rows.iter().map(|row| row.1).collect();
    let mut winners = BTreeMap::new();
    let mut prior_ordinals = BTreeSet::new();
    for (token, rank, ordinal) in request.prior_winners {
        if !(1..=5).contains(&rank)
            || ordinal >= first
            || !touched.contains(&token)
            || !prior_ordinals.insert(ordinal)
            || winners.insert(token, (rank, ordinal)).is_some()
        {
            return Err(INVALID);
        }
    }
    let mut buckets: [Vec<ProjectedRow>; 5] = std::array::from_fn(|_| Vec::new());
    for (index, (ordinal, token, rank, cisco, path, line)) in request.rows.into_iter().enumerate() {
        if first.checked_add(index as u64) != Some(ordinal) || !(1..=5).contains(&rank) {
            return Err(INVALID);
        }
        let candidate = (rank, ordinal);
        winners
            .entry(token)
            .and_modify(|current| {
                if rank > current.0 || (rank == current.0 && ordinal < current.1) {
                    *current = candidate;
                }
            })
            .or_insert(candidate);
        let level = match rank {
            4 | 5 => 2, // error
            3 => 1,     // warning
            _ => 0,     // note
        };
        let location = match (path, line) {
            (true, true) => 2,
            (true, false) => 1,
            (false, _) => 0,
        };
        buckets[usize::from(5 - rank)].push((ordinal, level, u8::from(cisco), location));
    }
    let winners: Vec<_> = winners
        .into_iter()
        .map(|(token, (rank, ordinal))| (token, rank, ordinal))
        .collect();
    Ok(json!({"schema": SCHEMA, "buckets": buckets, "winners": winners}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(rows: Value, prior_winners: Value) -> Vec<u8> {
        serde_json::to_vec(&json!({"schema": SCHEMA, "rows": rows, "prior_winners": prior_winners}))
            .unwrap()
    }

    #[test]
    fn frame_keeps_earlier_ties_and_replaces_lower_rank() {
        let reply = project(&request(
            json!([
                [10, 0, 5, true, true, true],
                [11, 1, 3, false, false, true],
                [12, 2, 1, false, true, false],
                [13, 0, 5, false, true, false]
            ]),
            json!([[0, 4, 3], [1, 3, 4]]),
        ))
        .unwrap();
        assert_eq!(reply["winners"], json!([[0, 5, 10], [1, 3, 4], [2, 1, 12]]));
        assert_eq!(
            reply["buckets"],
            json!([
                [[10, 2, 1, 2], [13, 2, 0, 1]],
                [],
                [[11, 1, 0, 0]],
                [],
                [[12, 0, 0, 1]]
            ])
        );
    }

    #[test]
    fn rejects_bad_frame_shape_and_prior_identity() {
        assert!(project(&request(json!([[3, 2, 0, false, false, false]]), json!([]))).is_err());
        assert!(project(&request(
            json!([[3, 2, 1, false, false, false]]),
            json!([[2, 2, 4]])
        ))
        .is_err());
        assert!(project(&request(
            json!([[3, 2, 1, false, false, false]]),
            json!([[4, 1, 1]])
        ))
        .is_err());
        assert!(project(&vec![b' '; MAX_WIRE + 1]).is_err());
    }
}
