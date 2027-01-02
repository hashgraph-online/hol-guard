use super::{
    fs_discovery::{config_with_raw, local, path_exists, rel},
    walk,
};
use serde_json::{json, Map, Value};
use std::{collections::BTreeSet, fs, path::Path};
fn direct_refs<'a>(v: &'a Value, out: &mut Vec<&'a str>, cap: usize) {
    if let Some(values) = v.as_array() {
        out.extend(values.iter().take(cap).filter_map(Value::as_str));
    } else if let Some(value) = v.as_str() {
        out.push(value);
    }
}
pub fn cursor(root: &Path, d: &Value, m: &Value, manifest_error: bool, raw: &str) -> Option<Value> {
    let marketplace = d["kind"] == "marketplace";
    // A failed manifest cannot contribute declarations, but default filesystem
    // observations are still useful to the security scanner.
    let empty = json!({});
    let m = if manifest_error { &empty } else { m };
    let mut refs = Vec::new();
    let mut config_refs = Vec::new();
    if marketplace {
        refs.extend(
            m["plugins"]
                .as_array()
                .into_iter()
                .flatten()
                .take(128)
                .filter_map(|entry| entry["source"].as_str()),
        );
    } else {
        for field in ["skills", "rules", "agents", "commands"] {
            if let Some(value) = m.get(field) {
                direct_refs(value, &mut refs, 128);
            } else if root.join(field).is_dir() {
                refs.push(field);
            }
        }
        for (field, default) in [("hooks", "hooks/hooks.json"), ("mcpServers", "mcp.json")] {
            if let Some(value) = m.get(field) {
                direct_refs(value, &mut config_refs, 128);
            } else if path_exists(&root.join(default)) {
                config_refs.push(default);
            }
        }
        refs.extend(config_refs.iter().copied());
    }
    let mut targets = Map::new();
    let mut json_files = Map::new();
    let mut raw_files = std::collections::BTreeMap::new();
    let mut readable = Map::new();
    for r in refs {
        let Some(p) = local(root, root, r, false) else {
            continue;
        };
        let relative = rel(root, &p)?;
        targets.insert(r.into(), json!(relative));
        if d["kind"] == "marketplace" {
            let candidate = p.join(".cursor-plugin/plugin.json");
            let name = rel(root, &candidate)?;
            readable.insert(
                r.into(),
                json!(local(root, root, &name, false).is_some_and(|p| p.is_file())),
            );
        }
    }
    // Reserve space for every occurrence in the component receipt, including
    // aliases of the same file. Missing JSON observations are already treated
    // as incomplete by Cursor's scanner checks.
    const COMPONENT_BYTES: usize = 8 * 1024 * 1024;
    let mut counts = std::collections::BTreeMap::<&str, usize>::new();
    for r in &config_refs {
        if let Some(relative) = targets.get(*r).and_then(Value::as_str) {
            *counts.entry(relative).or_default() += 1;
        }
    }
    let mut seen = BTreeSet::new();
    let mut bytes = 0usize;
    for r in config_refs {
        let Some(relative) = targets.get(r).and_then(Value::as_str) else {
            continue;
        };
        if !seen.insert(relative) {
            continue;
        }
        let Some(p) = super::fs_parse::manifest_path(root, &json!(relative)) else {
            continue;
        };
        if !p.is_file() {
            continue;
        }
        let (v, _, raw) = config_with_raw(root, &p, 1024 * 1024);
        let Some(raw) = raw else {
            continue;
        };
        let cost = super::raw_value::serialize(&raw)
            .len()
            .saturating_add(32)
            .saturating_mul(counts[relative]);
        if bytes.saturating_add(cost) > COMPONENT_BYTES {
            continue;
        }
        bytes += cost;
        json_files.insert(relative.into(), v);
        raw_files.insert(relative.into(), raw);
    }
    let mut files = Vec::new();
    let mut skipped = Vec::new();
    let inspect_instructions = !marketplace
        && ["skills", "rules", "agents", "commands"]
            .iter()
            .any(|name| m.get(*name).is_some() || root.join(name).is_dir());
    let mut pending = if inspect_instructions {
        vec![root.to_owned()]
    } else {
        vec![]
    };
    let mut count = 0;
    let mut complete = true;
    let ignored = [
        "node_modules",
        ".git",
        "dist",
        ".next",
        "coverage",
        ".turbo",
        "__pycache__",
        ".venv",
        "venv",
    ];
    while let Some(path) = pending.pop() {
        let Ok(entries) = fs::read_dir(path) else {
            complete = false;
            break;
        };
        for e in entries {
            let Ok(e) = e else {
                complete = false;
                break;
            };
            count += 1;
            if count > 4096 {
                complete = false;
                break;
            }
            let p = e.path();
            let Ok(ty) = e.file_type() else {
                complete = false;
                break;
            };
            let relative = rel(root, &p)?;
            if ty.is_symlink()
                || (ty.is_dir() && e.file_name().to_str().is_some_and(|n| ignored.contains(&n)))
            {
                skipped.push(relative)
            } else if ty.is_dir() {
                pending.push(p)
            } else if ty.is_file() {
                files.push(relative)
            } else {
                skipped.push(relative)
            }
        }
        if !complete {
            files.clear();
            skipped.clear();
            break;
        }
    }
    if !complete {
        files.clear();
        skipped.clear();
    }
    files.sort();
    let mut dirs = Map::new();
    for k in ["skills", "rules", "agents", "commands"] {
        dirs.insert(k.into(), json!(root.join(k).is_dir()));
    }
    let observed = json!({"manifest":if manifest_error{Value::Null}else{m.clone()},"marketplace":d["kind"]=="marketplace","targets":targets,"json_files":json_files,"marketplace_readable":readable,
        "files":files,"skipped":skipped,"walk_complete":complete,"dirs":dirs,
        "exists":{"hooks/hooks.json":path_exists(&root.join("hooks/hooks.json")),"mcp.json":path_exists(&root.join("mcp.json"))}});
    let mut result = super::cursor::parse(&observed);
    let raw = super::raw_value::parse(if manifest_error { "{}" } else { raw })?;
    result["component_manifests_json"] =
        json!(super::cursor::raw_components(&observed, &raw, &raw_files));
    Some(result)
}
pub fn claude(root: &Path, d: &Value, m: &Value, raw: &str) -> Option<Value> {
    claude_with_walk(root, d, m, raw, |root, path| {
        walk::walk(root, path, "*", false)
    })
}
fn claude_with_walk(
    root: &Path,
    d: &Value,
    m: &Value,
    raw: &str,
    mut walk_dir: impl FnMut(&Path, &Path) -> Vec<std::path::PathBuf>,
) -> Option<Value> {
    let raw_entry = d["entry_json"]
        .as_str()
        .and_then(|s| super::pyjson::parse_escaping_lone_surrogates(s).ok());
    let cooked = raw_entry.as_ref().map(super::fs_discovery::py_value);
    let entry = cooked.as_ref().unwrap_or(&d["entry"]);
    let mut refs = Vec::new();
    let mut walk_refs = Vec::new();
    let mut skill_refs = Vec::new();
    let mut config_refs = Vec::new();
    if d["kind"] != "marketplace" {
        let has_entry = entry.as_object().is_some_and(|o| !o.is_empty());
        let overlay_exists = has_entry && d["overlay"] == true;
        let effective = if has_entry && !overlay_exists {
            entry
        } else {
            m
        };
        let overlay = if overlay_exists && entry.get("strict").is_none_or(|v| v == true) {
            entry
        } else {
            &Value::Null
        };
        for (field, dir) in [
            ("commands", "commands"),
            ("agents", "agents"),
            ("outputStyles", "output-styles"),
            ("themes", "themes"),
        ] {
            let declared = if field == "themes" {
                effective["experimental"]
                    .get("themes")
                    .or_else(|| effective.get(field))
            } else {
                effective.get(field)
            };
            if declared.is_none() && overlay.get(field).is_none() {
                refs.push(dir);
                walk_refs.push(dir);
            } else {
                for source in [declared.unwrap_or(&Value::Null), &overlay[field]] {
                    for value in super::claude::values(field, source) {
                        if let Some(path) = value.as_str().filter(|p| p.starts_with("./")) {
                            refs.push(path);
                            if field != "agents" {
                                walk_refs.push(path)
                            }
                        }
                    }
                }
            }
        }
        let replace = d["same_marketplace_root"] == true
            && (overlay.get("skills").is_some()
                || (!overlay_exists && entry.get("skills").is_some()));
        if !replace {
            refs.push("skills");
            walk_refs.push("skills");
        }
        refs.push("SKILL.md");
        for source in [&effective["skills"], &overlay["skills"]] {
            for value in super::claude::values("skills", source) {
                if let Some(path) = value.as_str().filter(|p| p.starts_with("./") || *p == ".") {
                    refs.push(path);
                    skill_refs.push(path);
                }
            }
        }
        config_refs.push("hooks/hooks.json");
        if !has_entry || overlay_exists {
            for value in super::claude::values("hooks", &effective["hooks"]) {
                if let Some(path) = value.as_str().filter(|p| p.starts_with("./")) {
                    config_refs.push(path);
                }
            }
        }
        refs.extend(config_refs.iter().copied());
        for (field, default) in [("mcpServers", ".mcp.json"), ("lspServers", ".lsp.json")] {
            refs.push(default);
            for value in super::claude::values(field, &effective[field]) {
                if let Some(path) = value.as_str().filter(|p| p.starts_with("./")) {
                    refs.push(path);
                }
            }
        }
    }
    let mut files = BTreeSet::new();
    let mut dirs = BTreeSet::new();
    let mut walks = Map::new();
    let mut json_files = Map::new();
    let mut raw_files = std::collections::BTreeMap::new();
    for r in refs {
        let Some(p) = local(root, root, r, true) else {
            continue;
        };
        let relative = rel(root, &p)?;
        if p.is_dir() {
            dirs.insert(relative.clone());
            let skill = p.join("SKILL.md");
            let direct_skill = skill_refs.contains(&r)
                && local(root, root, &rel(root, &skill)?, true).is_some()
                && skill.is_file();
            if direct_skill {
                files.insert(rel(root, &skill)?);
            }
            if (walk_refs.contains(&r) || skill_refs.contains(&r) && !direct_skill)
                && !walks.contains_key(&relative)
            {
                let children = walk_dir(root, &p);
                walks.insert(
                    relative.clone(),
                    json!(children
                        .iter()
                        .map(|p| rel(root, p))
                        .collect::<Option<Vec<_>>>()?),
                );
            }
        } else if p.is_file() {
            files.insert(relative.clone());
            if relative.ends_with(".json")
                && config_refs.contains(&r)
                && !json_files.contains_key(&relative)
            {
                let (m, raw) = super::fs_parse::raw_manifest(root, &p, 1024 * 1024)
                    .unwrap_or((json!({}), "{}".into()));
                if let Some(v) = super::raw_value::parse(&raw) {
                    raw_files.insert(relative.clone(), v);
                }
                json_files.insert(relative, m);
            }
        }
    }
    let directory_exists = ["commands", "agents", "output-styles", "themes", "skills"]
        .into_iter()
        .filter(|p| root.join(p).is_dir())
        .collect::<Vec<_>>();
    let observed = json!({"manifest":m,"entry":entry,"overlay":d["overlay"]==true,"marketplace":d["kind"]=="marketplace","single":d["kind"]=="single-plugin","same_marketplace_root":d["same_marketplace_root"]==true,
        "safe_dirs":dirs,"safe_files":files,"directory_exists":directory_exists,"walks":walks,"json_files":json_files});
    let mut result = super::claude::parse(&observed);
    let raw_manifest = super::raw_value::parse(raw)?;
    let raw_entry = raw_entry.unwrap_or_else(|| {
        super::raw_value::parse(&entry.to_string()).unwrap_or(super::pyjson::PyVal::Null)
    });
    let (manifest, components) =
        super::claude::raw_projection(&observed, &raw_manifest, &raw_entry, &raw_files);
    result["raw_manifest_json"] = json!(manifest);
    result["component_manifests_json"] = json!(components);
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cursor_failed_manifest_observes_defaults_without_trusting_declarations() {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        fs::create_dir_all(root.join("rules")).unwrap();
        fs::write(root.join("rules/local.mdc"), "# Fixture").unwrap();
        fs::write(root.join("mcp.json"), r#"{"mcpServers":{"safe":{}}}"#).unwrap();
        let result = cursor(
            &root,
            &json!({"kind":"plugin"}),
            &json!({"rules":"missing","mcpServers":"missing.json"}),
            true,
            "not JSON",
        )
        .unwrap();
        assert_eq!(result["manifest_parse_error"], true);
        assert_eq!(result["components"]["rules"], json!(["rules/local.mdc"]));
        assert_eq!(result["components"]["mcp_files"], json!(["mcp.json"]));
        assert_eq!(
            serde_json::from_str::<Value>(result["component_manifests_json"].as_str().unwrap())
                .unwrap(),
            json!([{"mcpServers":{"safe":{}}}])
        );
    }
    #[test]
    fn cursor_only_reads_config_references_within_declaration_limit() {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        let mut refs = vec![json!({"inline":{"command":"unrelated.json"}})];
        fs::write(
            root.join("unrelated.json"),
            r#"{"mcpServers":{"unrelated":{}}}"#,
        )
        .unwrap();
        for i in 0..129 {
            let path = format!("config-{i}.json");
            fs::write(root.join(&path), r#"{"mcpServers":{}}"#).unwrap();
            refs.push(json!(path));
        }
        let manifest = json!({"name":"demo","mcpServers":refs});
        let result = cursor(
            &root,
            &json!({"kind":"plugin"}),
            &manifest,
            false,
            &manifest.to_string(),
        )
        .unwrap();
        let files = result["components"]["mcp_files"].as_array().unwrap();
        assert_eq!(files.len(), 127);
        assert!(!files.contains(&json!("config-127.json")));
        assert!(!files.contains(&json!("unrelated.json")));
        assert_eq!(result["metadata"]["components_incomplete"], "true");
    }
    #[test]
    fn cursor_aggregate_budget_keeps_identity_and_checked_neighbor() {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        fs::write(
            root.join("big.json"),
            json!({"value":"x".repeat(900_000)}).to_string(),
        )
        .unwrap();
        fs::write(root.join("small.json"), r#"{"mcpServers":{"safe":{}}}"#).unwrap();
        let mut refs = (0..40)
            .map(|i| if i % 2 == 0 { "big.json" } else { "./big.json" })
            .collect::<Vec<_>>();
        refs.push("small.json");
        let manifest = json!({"name":"fixture","mcpServers":refs});
        let result = cursor(
            &root,
            &json!({"kind":"plugin"}),
            &manifest,
            false,
            &manifest.to_string(),
        )
        .unwrap();
        assert_eq!(result["name"], "fixture");
        assert_eq!(result["metadata"]["components_incomplete"], "true");
        assert_eq!(result["components"]["mcp_files"], json!(["small.json"]));
        let raw = result["component_manifests_json"].as_str().unwrap();
        assert!(raw.len() < 1024);
        assert_eq!(
            serde_json::from_str::<Value>(raw).unwrap(),
            json!([{"mcpServers":{"safe":{}}}])
        );
    }
    #[test]
    fn claude_walks_each_declared_directory_once() {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        for name in [
            "reports/summary.md",
            "charts/caption.md",
            "commands/unused.md",
            "direct/SKILL.md",
            "direct/sub/unused.md",
        ] {
            let path = root.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "# fixture").unwrap();
        }
        let raw = r#"{"commands":["./reports","./reports/.","./charts"],"skills":"./direct"}"#;
        let manifest: Value = serde_json::from_str(raw).unwrap();
        let mut walked = Vec::new();
        let actual = claude_with_walk(
            &root,
            &json!({"kind":"single-plugin"}),
            &manifest,
            raw,
            |root, path| {
                walked.push(path.to_owned());
                walk::walk(root, path, "*", false)
            },
        )
        .unwrap();
        assert_eq!(
            actual["components"]["commands"],
            json!(["charts/caption.md", "reports/summary.md"])
        );
        assert_eq!(actual["components"]["skills"], json!(["direct/SKILL.md"]));
        assert_eq!(walked, [root.join("reports"), root.join("charts")]);
        walked.clear();
        let market = claude_with_walk(
            &root,
            &json!({"kind":"marketplace"}),
            &manifest,
            raw,
            |root, path| {
                walked.push(path.to_owned());
                walk::walk(root, path, "*", false)
            },
        )
        .unwrap();
        assert!(walked.is_empty());
        assert!(market["components"].as_object().unwrap().is_empty());
    }
}
