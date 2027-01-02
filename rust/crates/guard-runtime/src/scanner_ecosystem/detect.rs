use super::text;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
fn string(v: &Value) -> &str {
    text(v).unwrap_or("")
}
fn priority(k: &str) -> u8 {
    match k {
        "single-plugin" | "extension" => 0,
        "workspace-bundle" => 1,
        "marketplace" => 2,
        _ => 99,
    }
}
fn within(root: &str, path: &str) -> bool {
    path == root
        || path
            .strip_prefix(root.trim_end_matches('/'))
            .is_some_and(|s| s.starts_with('/'))
}
fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or("")
}
pub fn dedupe(d: &Value) -> Value {
    // The path spellings are observations; actual native detection must supply
    // canonical identities, not trust arbitrary caller strings.
    let candidates = d["candidates"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let claude: BTreeSet<_> = candidates
        .iter()
        .filter(|c| c["ecosystem"] == "claude" && !c["entry_name"].is_null())
        .map(|c| string(&c["resolved_root"]))
        .collect();
    let mut unique = BTreeMap::new();
    let mut indexes: Vec<usize> = Vec::new();
    for (i, c) in candidates.iter().enumerate() {
        let eco = string(&c["ecosystem"]);
        let root = string(&c["resolved_root"]);
        let kind = string(&c["kind"]);
        let entry = text(&c["entry_name"]);
        let manifest_key = eco == "mcp"
            || (eco == "cursor" && kind == "marketplace")
            || (eco == "claude"
                && (entry.is_some() || (kind == "marketplace" && claude.contains(root))));
        let loc = if manifest_key {
            if eco == "cursor" {
                text(&c["manifest_key"])
            } else {
                text(&c["resolved_manifest_key"])
            }
            .unwrap_or(root)
        } else {
            root
        };
        let key = (
            eco,
            loc,
            entry.unwrap_or(""),
            if entry.is_some() { root } else { "" },
        );
        if let Some(&slot) = unique.get(&key) {
            let old: usize = indexes[slot];
            if priority(kind) < priority(string(&candidates[old]["kind"])) {
                indexes[slot] = i;
            }
        } else {
            unique.insert(key, indexes.len());
            indexes.push(i);
        }
    }
    let opencode: BTreeSet<_> = indexes
        .iter()
        .filter_map(|&i| {
            let c = &candidates[i];
            (c["ecosystem"] == "opencode" && basename(string(&c["manifest"])) == "package.json")
                .then_some(string(&c["resolved_root"]))
        })
        .collect();
    indexes.retain(|&i| {
        let c = &candidates[i];
        !(c["ecosystem"] == "codex"
            && c["kind"] == "single-plugin"
            && opencode.contains(string(&c["resolved_root"]))
            && c["wrapper"] == "compatible")
    });
    let host: BTreeSet<_> = indexes
        .iter()
        .filter_map(|&i| {
            let c = &candidates[i];
            let eco = string(&c["ecosystem"]);
            (!["agent-plugins", "cursor", "mcp", "skill"].contains(&eco)
                && !(eco == "claude" && c["kind"] == "marketplace"))
                .then_some(string(&c["resolved_root"]))
        })
        .collect();
    let portable: BTreeSet<_> = indexes
        .iter()
        .filter_map(|&i| {
            let c = &candidates[i];
            (c["ecosystem"] == "agent-plugins").then_some(string(&c["resolved_root"]))
        })
        .collect();
    let skills: BTreeSet<_> = portable
        .iter()
        .flat_map(|p| {
            d["portable_skills"][*p]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
        })
        .collect();
    indexes.retain(|&i| {
        let c = &candidates[i];
        let eco = string(&c["ecosystem"]);
        if !["mcp", "skill"].contains(&eco) {
            return true;
        }
        let root = string(&c["resolved_root"]);
        let manifest = basename(string(&c["manifest"]));
        let covered_portable = (eco == "mcp" && manifest == "mcp.json" && portable.contains(root))
            || (eco == "skill"
                && text(&c["resolved_manifest"]).is_some_and(|m| skills.contains(m)));
        let covered_host = host.iter().any(|h| within(h, root))
            && !(eco == "mcp" && manifest == "server.json" && c["registry"] == true);
        !covered_portable && !covered_host
    });
    indexes.sort_by_key(|&i| {
        let c = &candidates[i];
        (
            string(&c["ecosystem"]),
            string(&c["root"]),
            string(&c["kind"]),
        )
    });
    json!(indexes)
}
