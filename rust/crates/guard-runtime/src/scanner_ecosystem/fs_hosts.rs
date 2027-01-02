use super::{
    fs_discovery::{config_with_raw, local, path_exists, rel},
    fs_parse::texts,
    walk,
};
use serde_json::{json, Map, Value};
use std::{collections::BTreeSet, fs, path::Path};
pub fn cursor(root: &Path, d: &Value, m: &Value, manifest_error: bool, raw: &str) -> Option<Value> {
    let mut refs = vec![
        "skills",
        "rules",
        "agents",
        "commands",
        "hooks/hooks.json",
        "mcp.json",
    ];
    for field in [
        "skills",
        "rules",
        "agents",
        "commands",
        "hooks",
        "mcpServers",
        "plugins",
    ] {
        texts(&m[field], &mut refs);
    }
    let mut config_refs = vec!["hooks/hooks.json", "mcp.json"];
    texts(&m["hooks"], &mut config_refs);
    texts(&m["mcpServers"], &mut config_refs);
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
        if p.is_file() && config_refs.contains(&r) {
            let (v, _, raw) = config_with_raw(root, &p, 1024 * 1024);
            json_files.insert(relative.clone(), v);
            if let Some(raw) = raw {
                raw_files.insert(relative.clone(), raw);
            }
        }
        if d["kind"] == "marketplace" {
            let candidate = p.join(".cursor-plugin/plugin.json");
            let name = rel(root, &candidate)?;
            readable.insert(
                r.into(),
                json!(local(root, root, &name, false).is_some_and(|p| p.is_file())),
            );
        }
    }
    let mut files = Vec::new();
    let mut skipped = Vec::new();
    let mut pending = vec![root.to_owned()];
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
    files.sort();
    let mut dirs = Map::new();
    for k in ["skills", "rules", "agents", "commands"] {
        dirs.insert(k.into(), json!(root.join(k).is_dir()));
    }
    let observed = json!({"manifest":if manifest_error{Value::Null}else{m.clone()},"marketplace":d["kind"]=="marketplace","targets":targets,"json_files":json_files,"marketplace_readable":readable,
        "files":files,"skipped":skipped,"walk_complete":complete,"dirs":dirs,
        "exists":{"hooks/hooks.json":path_exists(&root.join("hooks/hooks.json")),"mcp.json":path_exists(&root.join("mcp.json"))}});
    let mut result = super::cursor::parse(&observed);
    let raw = super::raw_value::parse(raw)?;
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
    let mut refs = vec![
        "commands",
        "agents",
        "output-styles",
        "themes",
        "skills",
        "SKILL.md",
        "hooks/hooks.json",
        ".mcp.json",
        ".lsp.json",
    ];
    for field in [
        "commands",
        "agents",
        "outputStyles",
        "themes",
        "skills",
        "hooks",
        "mcpServers",
        "lspServers",
        "experimental",
    ] {
        texts(&m[field], &mut refs);
        texts(&entry[field], &mut refs);
    }
    let mut config_refs = vec!["hooks/hooks.json"];
    texts(&m["hooks"], &mut config_refs);
    texts(&entry["hooks"], &mut config_refs);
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
            if !walks.contains_key(&relative) {
                let children = walk_dir(root, &p);
                walks.insert(
                    relative.clone(),
                    json!(children
                        .iter()
                        .map(|p| rel(root, p))
                        .collect::<Option<Vec<_>>>()?),
                );
            }
            let skill = p.join("SKILL.md");
            if local(root, root, &rel(root, &skill)?, true).is_some() && skill.is_file() {
                files.insert(rel(root, &skill)?);
            }
        } else if p.is_file() {
            files.insert(relative.clone());
            if relative.ends_with(".json") && config_refs.contains(&r) {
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
    fn claude_walks_each_declared_directory_once() {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        for name in ["reports/summary.md", "charts/caption.md"] {
            let path = root.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "# fixture").unwrap();
        }
        let raw = r#"{"commands":["./reports","./reports/.","./charts"]}"#;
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
        assert_eq!(walked, [root.join("reports"), root.join("charts")]);
    }
}
