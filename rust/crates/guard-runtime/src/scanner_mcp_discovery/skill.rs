//! Passive, read-only integrity claims; no URI is fetched or opened here.
use base64::Engine;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
struct Address<'a> {
    scheme: String,
    netloc: &'a str,
    path: Vec<String>,
}

fn address(raw: &str) -> Option<Address<'_>> {
    if raw.is_empty()
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._~:/?#[]@!$&'()*+,;=%-".contains(&b))
    {
        return None;
    }
    let bytes = raw.as_bytes();
    for (i, b) in bytes.iter().enumerate() {
        if *b == b'%'
            && !bytes
                .get(i + 1..i + 3)
                .is_some_and(|s| s.iter().all(u8::is_ascii_hexdigit))
        {
            return None;
        }
    }
    let (scheme, rest) = raw.split_once(':')?;
    if !scheme
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphabetic)
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    {
        return None;
    }
    let (netloc, rest) = if let Some(authority) = rest.strip_prefix("//") {
        let end = authority.find(['/', '?', '#']).unwrap_or(authority.len());
        (&authority[..end], &authority[end..])
    } else {
        ("", rest)
    };
    if netloc.contains(['[', ']']) {
        let (_, after) = netloc.rsplit_once('@').map_or(("", netloc), |v| v);
        let (host, suffix) = after.strip_prefix('[')?.split_once(']')?;
        if !suffix.is_empty() && !suffix.starts_with(':') {
            return None;
        }
        if let Some(stripped) = host.strip_prefix('v') {
            let (ver, suffix) = stripped.split_once('.')?;
            if ver.is_empty() || suffix.is_empty() || !ver.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
        } else {
            let ip = host.split_once('%').map_or(host, |(ip, _)| ip);
            if ip.parse::<std::net::Ipv6Addr>().is_err() {
                return None;
            }
        }
    }
    if rest.contains(['[', ']']) {
        return None;
    }
    let raw_path = rest.split(['?', '#']).next()?;
    if raw_path.is_empty() {
        return None;
    }
    let path: Option<Vec<String>> = raw_path
        .split('/')
        .map(|part| {
            let decoded = percent_encoding::percent_decode_str(part)
                .decode_utf8()
                .ok()?;
            if matches!(decoded.as_ref(), "." | "..")
                || decoded
                    .chars()
                    .any(|c| matches!(c, '/' | '\\' | '\u{0000}'..='\u{001f}' | '\u{007f}'))
            {
                return None;
            }
            Some(decoded.into_owned())
        })
        .collect();
    let path = path?;
    if path.last().is_none_or(String::is_empty) || path.iter().skip(1).any(String::is_empty) {
        return None;
    }
    Some(Address {
        scheme: scheme.to_ascii_lowercase(),
        netloc,
        path,
    })
}
#[cfg(test)]
pub fn is_skill_uri(value: &Value) -> bool {
    value
        .as_str()
        .and_then(address)
        .is_some_and(|a| a.path.last().is_some_and(|s| s == "SKILL.md"))
}
fn frontmatter_ok(frontmatter: &Map<String, Value>, dir: &str) -> bool {
    let Some(name) = frontmatter.get("name").and_then(Value::as_str) else {
        return false;
    };
    let Some(desc) = frontmatter.get("description").and_then(Value::as_str) else {
        return false;
    };
    let py_nonempty = |s: &str| {
        !s.trim_matches(|c: char| c.is_whitespace() || matches!(c, '\u{001c}'..='\u{001f}'))
            .is_empty()
    };
    if name != dir
        || name.is_empty()
        || name.len() > 64
        || !name.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
        || !py_nonempty(desc)
        || guard_runtime_pyjson::escaped_code_points(desc).count() > 1024
    {
        return false;
    }
    for key in ["license", "compatibility", "allowed-tools"] {
        if let Some(v) = frontmatter.get(key) {
            let Some(s) = v.as_str() else {
                return false;
            };
            if key == "compatibility"
                && (!py_nonempty(s) || guard_runtime_pyjson::escaped_code_points(s).count() > 500)
            {
                return false;
            }
        }
    }
    frontmatter.get("metadata").is_none_or(|v| {
        v.as_object()
            .is_some_and(|m| m.values().all(Value::is_string))
    })
}
fn valid_digest(value: &Value) -> bool {
    value
        .as_str()
        .and_then(|s| s.strip_prefix("sha256:"))
        .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
}
fn nonnegative_integer(value: &Value) -> bool {
    super::frames::integer(value) && super::decimal(value).is_some()
}
pub fn has_manifest(skill: &Value) -> bool {
    let Some(uri) = skill.get("uri").and_then(Value::as_str) else {
        return false;
    };
    let Some(addr) = address(uri) else {
        return false;
    };
    if addr.path.last().is_none_or(|v| v != "SKILL.md") {
        return false;
    }
    let Some(front) = skill.get("frontmatter").and_then(Value::as_object) else {
        return false;
    };
    let dir = &addr.path[..addr.path.len() - 1];
    let name = dir
        .last()
        .filter(|v| !v.is_empty())
        .map_or(addr.netloc, String::as_str);
    if !frontmatter_ok(front, name) {
        return false;
    }
    if skill["resources"] == "dynamic" {
        return true;
    }
    let Some(resources) = skill.get("resources").and_then(Value::as_array) else {
        return false;
    };
    let mut seen = BTreeSet::new();
    for item in resources {
        let Some(resource_uri) = item.get("uri").and_then(Value::as_str) else {
            return false;
        };
        if !seen.insert(resource_uri) {
            return false;
        }
        let Some(resource) = address(resource_uri) else {
            return false;
        };
        if (resource.scheme.as_str(), resource.netloc) != (addr.scheme.as_str(), addr.netloc)
            || resource.path.len() <= dir.len()
            || !resource.path.starts_with(dir)
            || !valid_digest(&item["digest"])
            || !nonnegative_integer(&item["size"])
        {
            return false;
        }
    }
    seen.contains(uri)
}
pub fn cache_hint(result: &Value) -> Option<(u64, &str)> {
    let ttl = result
        .get("ttlMs")?
        .as_u64()
        .filter(|n| *n < (1u64 << 53))?;
    let scope = result.get("cacheScope")?.as_str()?;
    matches!(scope, "public" | "private").then_some((ttl, scope))
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillFile {
    pub uri: String,
    pub digest: String,
    pub size: u64,
}
impl SkillFile {
    /// Byte equality only. Primary-document YAML metadata proof remains separate.
    pub fn matching_bytes(&self, response: &Value) -> Option<Vec<u8>> {
        let result = response.get("result")?.as_object()?;
        if response.get("error").is_some()
            || result.get("resultType")?.as_str() != Some("complete")
            || result.contains_key("nextCursor")
        {
            return None;
        }
        let contents = result.get("contents")?.as_array()?;
        let [item] = contents.as_slice() else {
            return None;
        };
        let item = item.as_object()?;
        if item.get("uri")?.as_str() != Some(self.uri.as_str())
            || item.contains_key("text") == item.contains_key("blob")
        {
            return None;
        }
        let bytes = if let Some(s) = item.get("text").and_then(Value::as_str) {
            guard_runtime_pyjson::escaped_code_points(s)
                .map(char::from_u32)
                .collect::<Option<String>>()?
                .into_bytes()
        } else {
            // Python validate=True permits noncanonical final pad bits. Retain
            // that behavior without accepting nonalphabet characters.
            let blob = item.get("blob")?.as_str()?;
            let engine = base64::engine::GeneralPurpose::new(
                &base64::alphabet::STANDARD,
                base64::engine::GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
            );
            engine.decode(blob).ok()?
        };
        if bytes.len() as u64 != self.size
            || format!("sha256:{:x}", Sha256::digest(&bytes)) != self.digest.to_ascii_lowercase()
        {
            return None;
        }
        Some(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn historical_skill_claims() {
        let rows: Vec<Value> = crate::scanner_mcp_discovery::test_oracle(include_bytes!(
            "../../hol-mcp-skill-oracle.json.gz"
        ));
        let mut count = 0;
        for row in rows {
            let request = &row["request"];
            let actual = match row["op"].as_str().unwrap() {
                "uri" => Value::Bool(is_skill_uri(request)),
                "manifest" => Value::Bool(has_manifest(request)),
                "cache" => serde_json::json!(cache_hint(request)),
                "file" => Value::Bool(
                    SkillFile {
                        uri: "test://synthetic/example/SKILL.md".into(),
                        digest: format!("sha256:{:x}", Sha256::digest(b"synthetic")),
                        size: 9,
                    }
                    .matching_bytes(request)
                    .is_some(),
                ),
                _ => panic!("unexpected oracle"),
            };
            assert_eq!(actual, row["result"], "{row}");
            count += 1;
        }
        assert_eq!(count, 172);
    }
}
