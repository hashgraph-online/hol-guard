//! Offline contributor review grouping. This cannot approve or suppress a finding.
use std::io::{Read, Write};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};

pub(crate) const COMMAND: &str = "scanner-contributor-review";
pub(crate) const FEATURE: &str = "native-scanner-contributor-review-v2";
const SCHEMA: &str = "guard.scanner-contributor-review.v2";
const MAX_ROWS: usize = 262_144;
const COLUMNS: usize = 12;
const RANK_BYTES: usize = 3;
const ROW_BYTES: usize = COLUMNS * RANK_BYTES;
// Only this operation accepts 12 MiB of base64, beneath hook-launch's 16 MiB
// envelope cap. The generic runtime reader and launcher retain their limits.
const MAX_WIRE: usize = (MAX_ROWS * ROW_BYTES).div_ceil(3) * 4 + 256;
const INVALID: &str = "invalid contributor review request";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request<'a> {
    schema: &'a str,
    row_count: usize,
    ranks: &'a str,
    uniform: Option<UniformFrame>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UniformFrame {
    first_ordinal: u64,
    prior: Option<Carry>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Carry {
    first_ordinal: u64,
    count: u64,
}

fn uniform_frame(frame: UniformFrame, rows: &[u8], count: usize) -> Result<Vec<u8>, &'static str> {
    if count == 0 || rows.iter().any(|&rank_byte| rank_byte != 0) {
        return Err(INVALID);
    }
    let mut carry = match frame.prior {
        Some(prior)
            if prior.count > 0
                && frame
                    .first_ordinal
                    .checked_sub(prior.first_ordinal)
                    .is_some_and(|span| prior.count <= span) =>
        {
            prior
        }
        Some(_) => return Err(INVALID),
        None => Carry {
            first_ordinal: frame.first_ordinal,
            count: 0,
        },
    };
    carry.count = carry.count.checked_add(count as u64).ok_or(INVALID)?;
    serde_json::to_vec(&serde_json::json!({"schema": SCHEMA, "carry": carry})).map_err(|_| INVALID)
}

pub(crate) fn run_command(reader: impl Read) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    reader
        .take((MAX_WIRE + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| INVALID)?;
    project(&bytes).map_err(str::to_string)
}

fn dense_ranks(rows: &[u8], count: usize) -> bool {
    let mut seen = vec![false; count];
    for column in 0..COLUMNS {
        let offset = column * RANK_BYTES;
        seen.fill(false);
        let mut distinct = 0;
        let mut max = 0;
        for row in rows.chunks_exact(ROW_BYTES) {
            let rank =
                u32::from_be_bytes([0, row[offset], row[offset + 1], row[offset + 2]]) as usize;
            let Some(member) = seen.get_mut(rank) else {
                return false;
            };
            if !*member {
                *member = true;
                distinct += 1;
            }
            max = max.max(rank + 1);
        }
        if distinct != max {
            return false;
        }
    }
    true
}

fn project(bytes: &[u8]) -> Result<Vec<u8>, &'static str> {
    if bytes.len() > MAX_WIRE {
        return Err(INVALID);
    }
    let request: Request<'_> = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    if request.schema != SCHEMA
        || request.row_count > MAX_ROWS
        || request.ranks.len() != request.row_count * ROW_BYTES / 3 * 4
    {
        return Err(INVALID);
    }
    let rows = STANDARD.decode(request.ranks).map_err(|_| INVALID)?;
    if rows.len() != request.row_count * ROW_BYTES {
        return Err(INVALID);
    }
    if let Some(frame) = request.uniform {
        return uniform_frame(frame, &rows, request.row_count);
    }
    if !dense_ranks(&rows, request.row_count) {
        return Err(INVALID);
    }
    let row = |ordinal| &rows[ordinal * ROW_BYTES..(ordinal + 1) * ROW_BYTES];
    let mut ordered: Vec<_> = (0..request.row_count).collect();
    // Fixed-width big-endian ranks preserve numeric order in byte comparisons.
    ordered
        .sort_unstable_by(|&left, &right| row(left).cmp(row(right)).then_with(|| left.cmp(&right)));
    // A singular group costs most: 6 ordinal digits + two brackets + comma.
    // No per-group allocations or unbounded serializer intermediates are needed.
    let mut reply = Vec::with_capacity(request.row_count * 9 + 64);
    write!(reply, r#"{{"schema":"{SCHEMA}","groups":["#).map_err(|_| INVALID)?;
    for (index, members) in ordered
        .chunk_by(|&left, &right| row(left) == row(right))
        .enumerate()
    {
        if index != 0 {
            reply.push(b',');
        }
        reply.push(b'[');
        for (index, ordinal) in members.iter().enumerate() {
            if index != 0 {
                reply.push(b',');
            }
            write!(reply, "{ordinal}").map_err(|_| INVALID)?;
        }
        reply.push(b']');
    }
    reply.extend_from_slice(b"]}");
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn request(rows: Vec<u8>, count: usize) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "schema": SCHEMA, "row_count": count, "ranks": STANDARD.encode(rows)
        }))
        .unwrap()
    }

    #[test]
    fn dense_ranks_and_ordinal_conservation() {
        let row = |rank| [0, 0, rank].repeat(COLUMNS);
        let response = project(&request([row(1), row(0), row(1)].concat(), 3)).unwrap();
        let response: Value = serde_json::from_slice(&response).unwrap();
        assert_eq!(response, json!({"schema": SCHEMA, "groups": [[1], [0, 2]]}));
        assert!(project(&request(row(1), 1)).is_err());
        assert!(project(&request([row(0), row(2), row(2)].concat(), 3)).is_err());
        assert!(project(&request(row(0), 2)).is_err());
        assert!(project(&request([row(0), row(0)].concat(), 1)).is_err());
        assert!(project(&request(vec![], MAX_ROWS + 1)).is_err());
        assert!(project(&vec![b' '; MAX_WIRE + 1]).is_err());
    }

    #[test]
    fn uniform_frames_reject_forged_order_overflow_and_nonuniform_ranks() {
        let call = |count, ranks: Vec<u8>, first_ordinal, prior| {
            project(
                &serde_json::to_vec(&json!({
                    "schema": SCHEMA, "row_count": count, "ranks": STANDARD.encode(ranks),
                    "uniform": {"first_ordinal": first_ordinal, "prior": prior}
                }))
                .unwrap(),
            )
        };
        let start = call(2, vec![0; 2 * ROW_BYTES], 9_u64, Value::Null).unwrap();
        let start: Value = serde_json::from_slice(&start).unwrap();
        let carried = call(1, vec![0; ROW_BYTES], 30, start["carry"].clone()).unwrap();
        let carried: Value = serde_json::from_slice(&carried).unwrap();
        assert_eq!(carried["carry"], json!({"count": 3, "first_ordinal": 9}));
        assert!(call(0, vec![], 30, start["carry"].clone()).is_err());
        assert!(call(1, vec![0; ROW_BYTES], 8, start["carry"].clone()).is_err());
        assert!(call(1, vec![1; ROW_BYTES], 30, start["carry"].clone()).is_err());
        assert!(call(
            1,
            vec![0; ROW_BYTES],
            30,
            json!({"first_ordinal": 9, "count": u64::MAX})
        )
        .is_err());
    }

    #[test]
    fn full_historical_cap_has_a_bounded_wire_and_response() {
        let mut rows = Vec::with_capacity(MAX_ROWS * ROW_BYTES);
        // An odd multiplier permutes the full power-of-two domain and
        // exercises sorting across a nonsorted input at the historical cap.
        let rank_at = |ordinal: usize| ordinal.wrapping_mul(65_537) % MAX_ROWS;
        for ordinal in 0..MAX_ROWS {
            let rank = rank_at(ordinal) as u32;
            for _ in 0..COLUMNS {
                rows.extend_from_slice(&rank.to_be_bytes()[1..]);
            }
        }
        let wire = request(rows, MAX_ROWS);
        assert!(wire.len() < MAX_WIRE);
        let answer = run_command(wire.as_slice()).unwrap();
        assert!(answer.len() < MAX_ROWS * 9 + 128);
        let answer: Value = serde_json::from_slice(&answer).unwrap();
        let groups = answer["groups"].as_array().unwrap();
        assert_eq!(groups.len(), MAX_ROWS);
        for (rank, group) in groups.iter().enumerate() {
            assert_eq!(group.as_array().unwrap().len(), 1);
            let ordinal = group[0].as_u64().unwrap() as usize;
            assert!(ordinal < MAX_ROWS);
            assert_eq!(rank_at(ordinal), rank);
        }
    }
}
