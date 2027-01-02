use super::{fields, text};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
fn name(v: &Value) -> Option<&str> {
    let s = v.as_str()?;
    let b = s.as_bytes();
    let alnum = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    (b.first().is_some_and(alnum)
        && b.last().is_some_and(alnum)
        && b.iter().all(|v| alnum(v) || matches!(v, b'.' | b'-')))
    .then_some(s)
}
fn descendants(path: &str, root: &str) -> bool {
    !root.is_empty() && path.strip_prefix(root).is_some_and(|s| s.starts_with('/'))
}
fn related(a: &str, b: &str) -> bool {
    a == b || a.is_empty() || b.is_empty() || descendants(a, b) || descendants(b, a)
}
fn glob_seg(s: &str, p: &str) -> bool {
    let s: Vec<u32> = super::pyjson::escaped_code_points(s).collect();
    let p: Vec<u32> = super::pyjson::escaped_code_points(p).collect();
    let mut states = BTreeSet::from([0usize]);
    let mut i = 0;
    while i < p.len() {
        if states.is_empty() {
            return false;
        }
        let ch = p[i];
        i += 1;
        if ch == '*' as u32 {
            states = (*states.first().unwrap()..=s.len()).collect();
            continue;
        }
        if ch == '?' as u32 {
            states = states
                .into_iter()
                .filter_map(|n| (n < s.len()).then_some(n + 1))
                .collect();
            continue;
        }
        if ch == '[' as u32 {
            let start = i;
            let neg = p.get(i) == Some(&('!' as u32));
            let mut end = i + usize::from(neg);
            if p.get(end) == Some(&(']' as u32)) {
                end += 1;
            }
            while end < p.len() && p[end] != ']' as u32 {
                end += 1;
            }
            if end < p.len() {
                let chars = &p[start + usize::from(neg)..end];
                i = end + 1;
                states = states
                    .into_iter()
                    .filter_map(|n| {
                        let c = *s.get(n)?;
                        let mut found = false;
                        let mut j = 0;
                        while j < chars.len() {
                            if j + 2 < chars.len() && chars[j + 1] == '-' as u32 {
                                found |= chars[j] <= c && c <= chars[j + 2];
                                j += 3;
                            } else {
                                found |= chars[j] == c;
                                j += 1;
                            }
                        }
                        (found != neg).then_some(n + 1)
                    })
                    .collect();
                continue;
            }
        }
        states = states
            .into_iter()
            .filter_map(|n| (s.get(n) == Some(&ch)).then_some(n + 1))
            .collect();
    }
    states.contains(&s.len())
}
fn matches(path: &str, pattern: &str) -> bool {
    let path: Vec<_> = path.split('/').collect();
    let mut states = BTreeSet::from([0usize]);
    for pat in pattern.split('/') {
        if states.is_empty() {
            return false;
        }
        if pat == "**" {
            states = (*states.first().unwrap()..=path.len()).collect()
        } else {
            states = states
                .into_iter()
                .filter_map(|i| path.get(i).filter(|s| glob_seg(s, pat)).map(|_| i + 1))
                .collect();
        }
    }
    states.contains(&path.len())
}
fn may_hide(skipped: &str, target: &str) -> bool {
    if related(skipped, target) {
        return true;
    }
    let mut fixed = Vec::new();
    for p in target.split('/') {
        if p.contains(['*', '?', '[']) {
            return related(skipped, &fixed.join("/"));
        }
        fixed.push(p);
    }
    false
}
fn suffix(p: &str) -> &str {
    let n = p.rsplit('/').next().unwrap_or("");
    n.rfind('.')
        .filter(|i| *i > 0 && *i + 1 < n.len())
        .map(|i| &n[i..])
        .unwrap_or("")
}
fn unpack(v: &Value) -> Vec<&Value> {
    v.as_array()
        .map(|a| a.iter().collect())
        .unwrap_or_else(|| vec![v])
}
fn target<'a>(d: &'a Value, v: &Value) -> Option<&'a str> {
    v.as_str().and_then(|s| d["targets"][s].as_str())
}
fn remote(source: &Value) -> bool {
    // Only lexical recognition: scheme is case-insensitive and Python urlsplit
    // strips ASCII tabs/newlines/CR and leading C0 controls.
    let Some(s) = source.as_str() else {
        return false;
    };
    let s = s
        .trim_start_matches(|c: char| c <= ' ')
        .replace(['\t', '\r', '\n'], "");
    let Some((scheme, rest)) = s.split_once("://") else {
        return false;
    };
    if !["http", "https"]
        .iter()
        .any(|x| scheme.eq_ignore_ascii_case(x))
    {
        return false;
    }
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty() {
        return false;
    }
    if !host.contains(['[', ']']) {
        return true;
    }
    let host = host.rsplit('@').next().unwrap_or("");
    let Some((address, remaining)) = host.strip_prefix('[').and_then(|s| s.split_once(']')) else {
        return false;
    };
    if remaining.contains(['[', ']']) || address.contains(['[', ']']) {
        return false;
    }
    if let Some(future) = address.strip_prefix('v') {
        return future.split_once('.').is_some_and(|(version, suffix)| {
            !version.is_empty()
                && version.bytes().all(|b| b.is_ascii_hexdigit())
                && !suffix.is_empty()
        });
    }
    address.parse::<std::net::Ipv6Addr>().is_ok()
        || address.split_once('%').is_some_and(|(ip, scope)| {
            !scope.is_empty() && !scope.contains('%') && ip.parse::<std::net::Ipv6Addr>().is_ok()
        })
}
fn instructions(d: &Value, m: &Value) -> (Map<String, Value>, bool) {
    let kinds = ["skills", "rules", "agents", "commands"];
    let mut out = Map::new();
    if !kinds
        .iter()
        .any(|k| m.get(*k).is_some() || d["dirs"][*k] == true)
    {
        return (out, true);
    }
    let mut complete = d["walk_complete"] == true;
    for kind in kinds {
        if m.get(kind).is_none() && d["dirs"][kind] != true {
            continue;
        }
        let default = json!(kind);
        let refs = unpack(m.get(kind).unwrap_or(&default));
        if refs.len() > 128 {
            complete = false
        }
        let mut found = BTreeSet::new();
        for v in refs.into_iter().take(128) {
            let Some(t) = target(d, v).filter(|p| !p.is_empty()) else {
                complete = false;
                continue;
            };
            let files: Vec<_> = d["files"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .filter(|p| {
                    (if kind == "skills" {
                        p.rsplit('/').next() == Some("SKILL.md")
                    } else {
                        matches!(suffix(p), ".md" | ".mdc")
                    }) && (descendants(p, t) || matches(p, t))
                })
                .collect();
            if files.is_empty()
                || d["skipped"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .any(|p| may_hide(p, t))
            {
                complete = false
            }
            found.extend(files);
        }
        if !found.is_empty() {
            out.insert(kind.into(), json!(found));
        }
    }
    (out, complete)
}
pub fn parse(d: &Value) -> Value {
    let empty = json!({});
    let m = d["manifest"]
        .as_object()
        .map(|_| &d["manifest"])
        .unwrap_or(&empty);
    let mut metadata = Map::new();
    let mut declarations = Vec::new();
    let marketplace = d["marketplace"] == true;
    let (mut components, mut complete) = if marketplace {
        let ok = m["plugins"].as_array().is_some_and(|entries| {
            entries.len() <= 128
                && entries.iter().take(128).all(|e| {
                    name(&e["name"]).is_some()
                        && e["source"]
                            .as_str()
                            .is_some_and(|s| d["marketplace_readable"][s] == true)
                })
        });
        if m["plugins"].as_array().is_some_and(|entries| {
            entries.iter().take(128).any(|e| {
                e["source"].as_str().is_some_and(|s| {
                    d["remote_observations"]
                        .get(s)
                        .and_then(Value::as_bool)
                        .unwrap_or_else(|| remote(&e["source"]))
                })
            })
        }) {
            metadata.insert("remote_entries_unchecked".into(), json!("true"));
        }
        (Map::new(), ok)
    } else {
        instructions(d, m)
    };
    if !marketplace {
        for (field, key, default) in [
            ("hooks", "hooks", "hooks/hooks.json"),
            ("mcpServers", "mcp_files", "mcp.json"),
        ] {
            if m.get(field).is_none() && d["exists"][default] != true {
                continue;
            }
            let default = json!(default);
            let refs = unpack(m.get(field).unwrap_or(&default));
            if refs.len() > 128 || (field == "hooks" && m[field].is_array()) {
                complete = false
            }
            let mut files = Vec::new();
            for v in refs.into_iter().take(128) {
                if v.is_object() {
                    declarations.push(json!({(field):v}));
                    metadata.insert(format!("inline_{key}"), json!("true"));
                    continue;
                }
                let Some(path) = target(d, v) else {
                    complete = false;
                    continue;
                };
                let Some(payload) = d["json_files"][path].as_object() else {
                    complete = false;
                    continue;
                };
                declarations.push(if field == "mcpServers" || payload.contains_key("hooks") {
                    Value::Object(payload.clone())
                } else {
                    json!({"hooks":payload})
                });
                if !files.contains(&path) {
                    files.push(path)
                }
            }
            if !files.is_empty() {
                components.insert(key.into(), json!(files));
            }
        }
    }
    if !complete {
        metadata.insert("components_incomplete".into(), json!("true"));
    }
    let mut out = fields(
        name(&m["name"]),
        text(&m["version"]),
        metadata,
        components,
        m,
        json!(declarations),
    );
    out["manifest_parse_error"] = json!(!d["manifest"].is_object());
    out
}

/// Preserve the original JSON values from the same bounded manifest reads.
pub fn raw_components(
    d: &Value,
    m: &super::pyjson::PyVal,
    files: &std::collections::BTreeMap<String, super::pyjson::PyVal>,
) -> String {
    use super::pyjson::PyVal;
    let mut out = Vec::new();
    if d["marketplace"] != true {
        for (field, default) in [("hooks", "hooks/hooks.json"), ("mcpServers", "mcp.json")] {
            if m.get(field).is_none() && d["exists"][default] != true {
                continue;
            }
            let fallback = PyVal::Str(default.into());
            let v = m.get(field).unwrap_or(&fallback);
            let single = [v.clone()];
            let refs = v.as_list().unwrap_or(&single);
            for v in refs.iter().take(128) {
                if v.as_dict().is_some() {
                    out.push(PyVal::Dict(vec![(field.into(), v.clone())]));
                    continue;
                }
                let Some(path) = v.as_str().and_then(|s| d["targets"][s].as_str()) else {
                    continue;
                };
                let Some(payload) = files.get(path).filter(|v| v.as_dict().is_some()) else {
                    continue;
                };
                out.push(if field == "mcpServers" || payload.get("hooks").is_some() {
                    payload.clone()
                } else {
                    PyVal::Dict(vec![("hooks".into(), payload.clone())])
                });
            }
        }
    }
    super::raw_value::serialize(&PyVal::List(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn glob_matches_one_surrogate_and_literal_escape() {
        assert!(glob_seg("\u{f0800}\u{f04ff}.md", "?.md"));
        assert!(glob_seg("\u{f0800}\u{f0800}.md", "?.md"));
    }
    #[test]
    fn remote_ipv6_marketplaces_require_separate_evidence() {
        assert!(remote(&json!("https://[2001:db8::1]/plugins")));
        assert!(remote(&json!("https://user@[fe80::1%eth0]:443/plugins")));
        assert!(!remote(&json!("https://[malformed]/plugins")));
    }
}
