//! Bounded HTTP/1.1 request reader, target parser, and single-pass redaction
//! helpers for [`crate::vault_egress_broker`].

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;

use zeroize::Zeroizing;

use crate::vault_egress_broker::BrokerSecret;
use crate::vault_routes::vault_normalize_allowed_host;

const MAX_LINE_BYTES: usize = 16 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_REQUEST_BODY_BYTES: usize = 2 * 1024 * 1024;

pub(crate) struct ParsedTarget {
    pub(crate) scheme: &'static str,
    pub(crate) authority: String,
    pub(crate) url: String,
    pub(crate) is_loopback: bool,
}

pub(crate) fn host_matches(allowed_hosts: &[String], authority: &str, scheme: &str) -> bool {
    if allowed_hosts.iter().any(|h| h == authority) {
        return true;
    }
    let default_port = if scheme == "https" { ":443" } else { ":80" };
    if let Some(bare) = authority.strip_suffix(default_port) {
        return allowed_hosts.iter().any(|h| h == bare);
    }
    false
}

fn host_is_loopback(authority: &str) -> bool {
    let host = authority
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(authority);
    host == "127.0.0.1" || host == "localhost"
}

pub(crate) fn parse_target(raw_target: &str) -> Result<ParsedTarget, (u16, &'static str)> {
    let (scheme, rest) = if let Some(rest) = raw_target.strip_prefix("/https/") {
        ("https", rest)
    } else if let Some(rest) = raw_target.strip_prefix("/http/") {
        ("http", rest)
    } else if let Some(rest) = raw_target.strip_prefix("http://") {
        ("http", rest)
    } else {
        return Err((400, "vault_egress_route_invalid"));
    };
    let (raw_authority, tail) = match rest.find(['/', '?']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let authority = vault_normalize_allowed_host(raw_authority)
        .map_err(|_| (400, "vault_egress_host_invalid"))?;
    let is_loopback = host_is_loopback(&authority);
    if scheme == "http" && !is_loopback {
        return Err((403, "vault_egress_https_required"));
    }
    let path_and_query = if tail.starts_with('/') {
        tail.to_owned()
    } else {
        format!("/{tail}")
    };
    let url = format!("{scheme}://{authority}{path_and_query}");
    Ok(ParsedTarget {
        scheme,
        authority,
        url,
        is_loopback,
    })
}

pub(crate) fn write_json_reply(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    payload: serde_json::Value,
) {
    let body = payload.to_string();
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body.as_bytes());
    let _ = stream.flush();
}

/// Reads a single `\n`-terminated line strictly capped at `max_bytes` before
/// allocation so an attacker cannot exhaust memory with an unterminated line.
fn read_line_capped<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<String, (u16, &'static str)> {
    let mut buf = Vec::new();
    let mut limited = reader.take((max_bytes + 1) as u64);
    let n = limited
        .read_until(b'\n', &mut buf)
        .map_err(|_| (400, "vault_egress_read_failed"))?;
    if n > max_bytes {
        return Err((431, "vault_egress_headers_too_large"));
    }
    String::from_utf8(buf).map_err(|_| (400, "vault_egress_header_not_utf8"))
}

pub(crate) struct IncomingRequest {
    pub(crate) method: String,
    pub(crate) raw_target: String,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

pub(crate) fn read_http_request(
    stream: &TcpStream,
) -> Result<IncomingRequest, (u16, &'static str)> {
    let mut reader = BufReader::new(stream);
    let line = read_line_capped(&mut reader, MAX_LINE_BYTES)?;
    if line.is_empty() {
        return Err((400, "vault_egress_empty_request"));
    }
    let mut parts = line.trim_end_matches(['\r', '\n']).split_whitespace();
    let method = parts
        .next()
        .filter(|m| !m.is_empty() && m.bytes().all(|b| b.is_ascii_uppercase()))
        .ok_or((400, "vault_egress_method_invalid"))?
        .to_owned();
    let raw_target = parts
        .next()
        .ok_or((400, "vault_egress_target_missing"))?
        .to_owned();

    let mut headers = Vec::new();
    let mut header_bytes = line.len();
    let mut content_length: usize = 0;
    let mut is_chunked = false;
    loop {
        let hline = read_line_capped(&mut reader, MAX_LINE_BYTES)?;
        if hline.is_empty() {
            break;
        }
        header_bytes += hline.len();
        if header_bytes > MAX_HEADER_BYTES {
            return Err((431, "vault_egress_headers_too_large"));
        }
        let trimmed = hline.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            let lower = name.trim().to_ascii_lowercase();
            let val = value.trim().to_owned();
            if lower == "content-length" {
                content_length = val
                    .parse::<usize>()
                    .map_err(|_| (400, "vault_egress_content_length_invalid"))?;
            } else if lower == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
            headers.push((lower, val));
        }
    }
    if content_length > MAX_REQUEST_BODY_BYTES {
        return Err((413, "vault_egress_body_too_large"));
    }
    let body = if is_chunked {
        read_chunked_body(&mut reader)?
    } else if content_length > 0 {
        let mut buf = vec![0_u8; content_length];
        reader
            .read_exact(&mut buf)
            .map_err(|_| (400, "vault_egress_body_truncated"))?;
        buf
    } else {
        Vec::new()
    };
    Ok(IncomingRequest {
        method,
        raw_target,
        headers,
        body,
    })
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, (u16, &'static str)> {
    let mut out = Vec::new();
    loop {
        let size_line = read_line_capped(reader, 256)?;
        let size_hex = size_line
            .trim()
            .split(';')
            .next()
            .unwrap_or_default()
            .trim();
        let size =
            usize::from_str_radix(size_hex, 16).map_err(|_| (400, "vault_egress_chunk_invalid"))?;
        if size == 0 {
            let _ = read_line_capped(reader, 256);
            break;
        }
        if out.len().saturating_add(size) > MAX_REQUEST_BODY_BYTES {
            return Err((413, "vault_egress_body_too_large"));
        }
        let start = out.len();
        out.resize(start + size, 0);
        reader
            .read_exact(&mut out[start..])
            .map_err(|_| (400, "vault_egress_chunk_truncated"))?;
        let mut crlf = [0_u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|_| (400, "vault_egress_chunk_invalid"))?;
    }
    Ok(out)
}

/// Single-pass replacement of `needle` in `input` into a fresh buffer, so even
/// a secret whose text appears inside `[REDACTED]` always terminates in O(n).
pub(crate) fn replace_bytes_once(
    input: &[u8],
    needle: &[u8],
    replacement: &[u8],
) -> (Vec<u8>, bool) {
    if needle.is_empty() || needle.len() > input.len() {
        return (input.to_vec(), false);
    }
    let mut out = Vec::with_capacity(input.len());
    let mut cursor = 0;
    let mut changed = false;
    while cursor < input.len() {
        if cursor + needle.len() <= input.len() && &input[cursor..cursor + needle.len()] == needle {
            out.extend_from_slice(replacement);
            cursor += needle.len();
            changed = true;
        } else {
            out.push(input[cursor]);
            cursor += 1;
        }
    }
    (out, changed)
}

/// Finds all match spans across all `needles` on the original input, merges
/// overlapping spans, and replaces every merged span in a single forward pass.
/// When `truncated_tail_drop` is `Some(raw_cut)`, all original bytes at or
/// beyond `raw_cut` are omitted (after redacting any secret spanning `raw_cut`)
/// so shrinking replacements can never pull an unredacted tail prefix into view.
pub(crate) fn redact_intervals(
    input: &[u8],
    needles: &[&[u8]],
    truncated_cut: Option<usize>,
) -> (Vec<u8>, bool) {
    let mut spans: Vec<(usize, usize)> = Vec::new();
    for needle in needles {
        if needle.is_empty() || needle.len() > input.len() {
            continue;
        }
        let mut idx = 0;
        while idx + needle.len() <= input.len() {
            if &input[idx..idx + needle.len()] == *needle {
                spans.push((idx, idx + needle.len()));
            }
            idx += 1;
        }
    }
    spans.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
    for (start, end) in spans {
        if let Some(last) = merged.last_mut() {
            if start <= last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        merged.push((start, end));
    }

    let limit = truncated_cut
        .map(|c| c.min(input.len()))
        .unwrap_or(input.len());
    let mut out = Vec::with_capacity(limit);
    let mut cursor = 0usize;
    let mut redacted = false;
    for (start, end) in merged {
        if start >= limit {
            break;
        }
        if start > cursor {
            out.extend_from_slice(&input[cursor..start]);
        }
        out.extend_from_slice(b"[REDACTED]");
        redacted = true;
        cursor = end;
        if cursor >= limit {
            break;
        }
    }
    if cursor < limit {
        out.extend_from_slice(&input[cursor..limit]);
    }
    (out, redacted)
}

pub(crate) fn redact_bytes(bytes: Vec<u8>, secrets: &[BrokerSecret]) -> (Vec<u8>, bool) {
    let needles: Vec<&[u8]> = secrets.iter().map(|s| s.value.as_bytes()).collect();
    redact_intervals(&bytes, &needles, None)
}

pub(crate) fn substitute_bytes_and_verify(
    input: Vec<u8>,
    target: &ParsedTarget,
    secrets: &[BrokerSecret],
    matched_any_secret: &mut bool,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let mut current = Zeroizing::new(input);
    for secret in secrets {
        let needle = secret.placeholder.as_bytes();
        if needle.is_empty() || needle.len() > current.len() {
            continue;
        }
        if current.windows(needle.len()).any(|w| w == needle) {
            *matched_any_secret = true;
            if !host_matches(&secret.allowed_hosts, &target.authority, target.scheme) {
                return Err("vault_egress_host_denied");
            }
            let (next, _) = replace_bytes_once(&current, needle, secret.value.as_bytes());
            *current = next;
        }
    }
    Ok(current)
}
