//! Page the immutable finite checker result, without re-observing source files.
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Serialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
const MAX_PAGE_FINDINGS: usize = 1024;
const MAX_REPLY: usize = 2 * 1024 * 1024;
const HEADER_LIMIT: usize = 512 * 1024;
const CHUNK_BYTES: usize = 1_400_000;

/// A whole-result byte page is needed when a single check header is too
/// large to repeat in the finding pages. The offset then counts bytes,
/// and the complete result digest pins all parts to the same evaluation.
fn byte_page(
    checks: &[Value],
    category: &str,
    digest: &str,
    start: usize,
) -> Result<Vec<u8>, &'static str> {
    let raw = serde_json::to_vec(checks).map_err(|_| "invalid category result")?;
    if start >= raw.len() {
        return Err("invalid category byte offset");
    }
    let end = raw.len().min(start.saturating_add(CHUNK_BYTES));
    let encoded = serde_json::to_vec(&serde_json::json!({
        "schema": "guard-scanner-category-byte-page.v1",
        "category": category, "request_sha256": digest,
        "start": start, "next": end, "total": raw.len(),
        "result_sha256": format!("{:x}", Sha256::digest(&raw)),
        "data": STANDARD.encode(&raw[start..end]),
    }))
    .map_err(|_| "invalid category byte page")?;
    if encoded.len() > MAX_REPLY {
        return Err("category byte page too large");
    }
    Ok(encoded)
}

#[derive(Serialize)]
struct CheckHeader {
    fields: Map<String, Value>,
    finding_count: usize,
}
#[derive(Serialize)]
struct PageGroup<'a> {
    check: usize,
    start: usize,
    findings: &'a [Value],
}
#[derive(Serialize)]
struct Page<'a> {
    schema: &'static str,
    category: &'a str,
    request_sha256: &'a str,
    start: usize,
    next: usize,
    total: usize,
    headers: Vec<CheckHeader>,
    groups: Vec<PageGroup<'a>>,
}

pub(super) fn page(
    checks: &Value,
    category: &str,
    request_sha256: &str,
    start: usize,
) -> Result<Vec<u8>, &'static str> {
    let checks = checks.as_array().ok_or("invalid category check list")?;
    let mut headers = Vec::with_capacity(checks.len());
    let mut evidence = Vec::with_capacity(checks.len());
    let mut total = 0usize;
    for check in checks {
        let fields = check.as_object().ok_or("invalid category check")?;
        let findings = fields
            .get("findings")
            .and_then(Value::as_array)
            .ok_or("invalid category findings")?;
        total = total
            .checked_add(findings.len())
            .ok_or("category findings overflow")?;
        let fields = fields
            .iter()
            .filter(|(key, _)| key.as_str() != "findings")
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        headers.push(CheckHeader {
            fields,
            finding_count: findings.len(),
        });
        evidence.push(findings);
    }
    if serde_json::to_vec(&headers)
        .map_err(|_| "invalid category headers")?
        .len()
        > HEADER_LIMIT
    {
        return byte_page(checks, category, request_sha256, start);
    }
    if start > total {
        return Err("invalid category page start");
    }
    let mut end = total.min(start.saturating_add(MAX_PAGE_FINDINGS));
    loop {
        let mut groups = Vec::new();
        let mut offset = 0usize;
        for (check, findings) in evidence.iter().enumerate() {
            let next = offset + findings.len();
            let first = start.max(offset);
            let last = end.min(next);
            if first < last {
                groups.push(PageGroup {
                    check,
                    start: first - offset,
                    findings: &findings[first - offset..last - offset],
                });
            }
            offset = next;
        }
        let encoded = serde_json::to_vec(&Page {
            schema: "guard-scanner-category-page.v1",
            category,
            request_sha256,
            start,
            next: end,
            total,
            headers: headers
                .iter()
                .map(|header| CheckHeader {
                    fields: header.fields.clone(),
                    finding_count: header.finding_count,
                })
                .collect(),
            groups,
        })
        .map_err(|_| "invalid category page encoding")?;
        if encoded.len() <= MAX_REPLY {
            return Ok(encoded);
        }
        if end <= start + 1 {
            return Err("category finding exceeds page bound");
        }
        end = start + (end - start) / 2;
    }
}
