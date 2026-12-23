//! Deterministic ZIP layout for already validated evaluation records.
//! No record content, paths or file handles cross this request.
use serde::Deserialize;
use serde_json::{json, Value};

use crate::runner_authority_op::{KindResult, ERR_INVALID};

pub(crate) const FEATURE: &str = "evaluation-evidence-archive-v1";
const MAX_ARCHIVE: usize = 64 * 1024 * 1024;
const SCHEMA: &str = "guard.evaluation-evidence-package.v1";
const PROOF: &str = "caller_supplied_unverified";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    limit: usize,
    profile_id: String,
    result_id: String,
    records: [Record; 2],
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    len: usize,
    crc: u32,
    sha256: String,
}

pub(crate) fn dispatch(args: &Value) -> KindResult {
    let request: Request = serde_json::from_value(args.clone()).map_err(|_| ERR_INVALID)?;
    let limit = request.limit.min(MAX_ARCHIVE);
    let [profile, result] = request.records;
    if profile.len > limit || result.len > limit || profile.len + result.len > limit {
        return Ok(json!({"error": "output_limit"}));
    }
    if [&profile, &result].iter().any(|record| {
        record.sha256.len() != 64
            || !record
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }) {
        return Err(ERR_INVALID);
    }
    let entry = |path: &str, record: &Record| {
        json!({
            "path": path, "sha256": record.sha256, "sizeBytes": record.len
        })
    };
    let mut manifest = json!({
        "files": [entry("profile.json", &profile), entry("result.json", &result)],
        "profileId": request.profile_id, "proofBoundary": PROOF,
        "resultId": request.result_id, "schemaVersion": SCHEMA
    });
    manifest.sort_all_objects();
    let mut manifest = serde_json::to_vec(&manifest).map_err(|_| ERR_INVALID)?;
    manifest.push(b'\n');
    let entries = [
        ("profile.json", profile.len, profile.crc),
        ("result.json", result.len, result.crc),
        ("manifest.json", manifest.len(), crc(&manifest)),
    ];
    let size = 22
        + entries
            .iter()
            .map(|(n, len, _)| 30 + 46 + n.len() * 2 + len)
            .sum::<usize>();
    if size > limit {
        return Ok(json!({"error": "output_limit"}));
    }
    let [profile, result, suffix] = layout(&entries, &manifest);
    Ok(json!({
        "schema": SCHEMA, "profile": hex::encode(profile), "result": hex::encode(result),
        "suffix": hex::encode(suffix), "size": size
    }))
}

fn crc(data: &[u8]) -> u32 {
    // IEEE CRC32 for the small deterministic manifest. Large record CRCs
    // arrive alongside their host-computed hashes, never the record bytes.
    let mut crc = u32::MAX;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}
fn u16le(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}
fn u32le(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn layout(entries: &[(&str, usize, u32); 3], manifest: &[u8]) -> [Vec<u8>; 3] {
    let mut fragments = [Vec::new(), Vec::new(), Vec::new()];
    let mut offset = 0usize;
    let mut central = Vec::new();
    for ((name, len, crc), local) in entries.iter().copied().zip(&mut fragments) {
        u32le(local, 0x0403_4b50);
        u32le(&mut central, 0x0201_4b50);
        u16le(&mut central, 0x0314); // Unix, ZIP specification 2.0.
        for target in [&mut *local, &mut central] {
            for field in [20, 0, 0, 0, 33] {
                // Version, flags, stored method, DOS time/date.
                u16le(target, field);
            }
            for field in [crc, len as u32, len as u32] {
                u32le(target, field);
            }
            u16le(target, name.len() as u16);
            u16le(target, 0); // Extras.
        }
        local.extend_from_slice(name.as_bytes());
        for field in [0, 0, 0] {
            // Comment, disk number, internal attributes.
            u16le(&mut central, field);
        }
        u32le(&mut central, 0o600 << 16);
        u32le(&mut central, offset as u32);
        central.extend_from_slice(name.as_bytes());
        offset += local.len() + len;
    }
    let suffix = &mut fragments[2];
    suffix.extend_from_slice(manifest);
    suffix.extend_from_slice(&central);
    u32le(suffix, 0x0605_4b50);
    for field in [0, 0, 3, 3] {
        u16le(suffix, field);
    }
    u32le(suffix, central.len() as u32);
    u32le(suffix, offset as u32);
    u16le(suffix, 0);
    fragments
}
