//! Live filesystem observations for the native ecosystem detector.
use super::{
    pyjson::{self, PyVal},
    secure_io, walk,
};
use serde_json::{json, Map, Value};
use std::{
    fs,
    path::{Path, PathBuf},
};
const LIMIT: usize = 2 * 1024 * 1024;
pub(crate) fn rel(root: &Path, p: &Path) -> Option<String> {
    let relative = p.strip_prefix(root).ok()?;
    Some(
        relative
            .components()
            .filter_map(|c| match c {
                std::path::Component::CurDir => None,
                _ => Some(c.as_os_str()),
            })
            .map(super::path_codec::encode)
            .collect::<Vec<_>>()
            .join("/"),
    )
}
pub(crate) fn safe_file(root: &Path, p: &Path) -> bool {
    fs::symlink_metadata(p).is_ok_and(|m| m.is_file())
        && fs::canonicalize(p).is_ok_and(|v| v.starts_with(root))
}
pub(crate) fn path_exists(p: &Path) -> bool {
    match fs::symlink_metadata(p) {
        Ok(_) => true,
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}
pub(crate) fn py_value(v: &PyVal) -> Value {
    match v {
        PyVal::Float(n) if !n.is_finite() => json!(0.5),
        PyVal::List(v) => json!(v.iter().map(py_value).collect::<Vec<_>>()),
        PyVal::Dict(v) => Value::Object(v.iter().map(|(k, x)| (k.clone(), py_value(x))).collect()),
        v => v.to_json().unwrap_or(Value::Null),
    }
}
pub(crate) fn config_with_raw(root: &Path, p: &Path, cap: usize) -> (Value, bool, Option<PyVal>) {
    let Ok(bytes) = secure_io::read(root, p, cap) else {
        return (Value::Null, false, None);
    };
    let Ok(s) = String::from_utf8(bytes) else {
        return (Value::Null, false, None);
    };
    let Ok(v) = pyjson::parse_escaping_lone_surrogates(&s) else {
        return (Value::Null, false, None);
    };
    (py_value(&v), true, Some(v))
}
pub(crate) fn config(root: &Path, p: &Path, cap: usize) -> (Value, bool) {
    let (m, ok, _) = config_with_raw(root, p, cap);
    (m, ok)
}
fn unsafe_or_uninspectable(result: std::io::Result<fs::Metadata>) -> bool {
    match result {
        Ok(m) => m.file_type().is_symlink(),
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}
fn observe(
    root: &Path,
    p: &Path,
    files: &mut Map<String, Value>,
    exists: &mut Map<String, Value>,
    symlink: &mut Map<String, Value>,
    dirs: &mut Map<String, Value>,
) -> Option<()> {
    let r = rel(root, p)?;
    files.insert(r.clone(), json!(safe_file(root, p)));
    exists.insert(r.clone(), json!(path_exists(p)));
    symlink.insert(
        r.clone(),
        json!(unsafe_or_uninspectable(fs::symlink_metadata(p))),
    );
    dirs.insert(r, json!(p.is_dir()));
    Some(())
}
pub(crate) fn local(root: &Path, base: &Path, reference: &str, claude: bool) -> Option<PathBuf> {
    local_with(root, base, reference, claude, |path| {
        fs::symlink_metadata(path)
    })
}
fn local_with(
    root: &Path,
    base: &Path,
    reference: &str,
    claude: bool,
    metadata: impl Fn(&Path) -> std::io::Result<fs::Metadata>,
) -> Option<PathBuf> {
    if reference.contains(['\\', '\0'])
        || reference.starts_with('/')
        || (!claude
            && (reference.is_empty()
                || super::pyjson::escaped_code_points(reference).count() > 512
                || reference.contains(':')))
    {
        return None;
    }
    let mut path = base.to_owned();
    let ignored = if claude {
        vec![
            "node_modules",
            ".git",
            ".venv",
            "venv",
            "dist",
            "__pycache__",
        ]
    } else {
        vec![
            "node_modules",
            ".git",
            ".venv",
            "venv",
            "dist",
            "__pycache__",
            ".next",
            "coverage",
            ".turbo",
        ]
    };
    for part in reference.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".."
            || ignored.contains(&part)
            || (part.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                && part.as_bytes().get(1) == Some(&b':'))
        {
            return None;
        }
        path.push(super::path_codec::decode(part)?);
        if unsafe_or_uninspectable(metadata(&path)) {
            return None;
        }
    }
    if claude && !path.exists() {
        return None;
    }
    let mut p = path.as_path();
    let resolved = loop {
        if let Ok(resolved) = fs::canonicalize(p) {
            break resolved;
        }
        p = p.parent()?;
    };
    if !resolved.starts_with(root) {
        return None;
    }
    Some(path)
}
pub fn run(d: &Value) -> Option<Value> {
    let supplied = PathBuf::from(super::path_codec::decode(d["root"].as_str()?)?);
    if !fs::symlink_metadata(&supplied)
        .is_ok_and(|meta| meta.is_dir() && !meta.file_type().is_symlink())
    {
        return Some(json!([]));
    }
    let Ok(root) = fs::canonicalize(&supplied) else {
        return Some(json!([]));
    };
    let selection = d["ecosystem"].as_str();
    let enabled = |name: &str| selection.is_none() || selection == Some(name);
    let files = walk::walk(&root, &root, "*", false);
    let names: Vec<_> = files.iter().map(|p| rel(&root, p)).collect::<Option<_>>()?;
    let mut manifests = Map::new();
    let mut mcp = Map::new();
    let mut raw_market = std::collections::BTreeMap::new();
    let mut roots = std::collections::BTreeSet::from([root.clone()]);
    let (mut known, mut exists, mut symlink, mut dirs, mut gui, mut entries) = (
        Map::new(),
        Map::new(),
        Map::new(),
        Map::new(),
        Map::new(),
        Map::new(),
    );
    for p in &files {
        let n = p.file_name().map(super::path_codec::encode)?;
        let n = n.as_str();
        let relevant = match n {
            "plugin.json" => enabled("agent-plugins"),
            "marketplace.json" => enabled("claude"),
            "package.json" => enabled("deepseek-harness") || enabled("opencode"),
            "mcp.json" | ".mcp.json" | "server.json" => enabled("mcp"),
            _ => false,
        };
        if relevant {
            let large_deepseek = n == "package.json"
                && enabled("deepseek-harness")
                && fs::symlink_metadata(p).is_ok_and(|meta| meta.len() > 32 * 1024 * 1024);
            let (m, ok, raw) = if large_deepseek {
                let recognized = super::large_package::deepseek_marker(&root, p)?;
                let manifest = if recognized {
                    json!({"dsh":{"bundle":{}}})
                } else {
                    Value::Null
                };
                (manifest, false, None)
            } else {
                config_with_raw(
                    &root,
                    p,
                    if matches!(n, "mcp.json" | ".mcp.json" | "server.json") {
                        LIMIT
                    } else if n == "package.json" && enabled("deepseek-harness") {
                        32 * 1024 * 1024
                    } else {
                        1024 * 1024
                    },
                )
            };
            let name = rel(&root, p)?;
            manifests.insert(name.clone(), m);
            if n == "marketplace.json" {
                if let Some(raw) = raw {
                    raw_market.insert(name.clone(), raw);
                }
            }
            if matches!(n, "mcp.json" | ".mcp.json" | "server.json") {
                mcp.insert(name, json!(ok));
            }
        }
        if let Some(parent) = p.parent() {
            roots.insert(parent.to_owned());
            if let Some(r) = parent.parent().filter(|r| r.starts_with(&root)) {
                roots.insert(r.to_owned());
            }
        }
    }
    let all_dirs = |eco: &str, pattern| {
        if enabled(eco) {
            walk::walk(&root, &root, pattern, true)
        } else {
            vec![]
        }
    };
    let claude_market: Vec<_> = files
        .iter()
        .filter(|p| {
            enabled("claude")
                && p.file_name().is_some_and(|n| n == "marketplace.json")
                && p.parent()
                    .and_then(Path::file_name)
                    .is_some_and(|n| n == ".claude-plugin")
        })
        .cloned()
        .collect();
    let cursor_dirs = all_dirs("cursor", ".cursor-plugin");
    let mut claude_paths = Map::new();
    let mut cursor_children = Map::new();
    for p in claude_market {
        let base = p.parent()?.parent()?;
        let r = rel(&root, base)?;
        let m = manifests
            .get(&rel(&root, &p)?)
            .cloned()
            .unwrap_or(Value::Null);
        let mut refs = Map::new();
        let prefix = m["metadata"]["pluginRoot"]
            .as_str()
            .and_then(|s| local(&root, base, s, true));
        if let (Some(s), Some(parent)) = (m["metadata"]["pluginRoot"].as_str(), prefix.as_ref()) {
            refs.insert(s.into(), json!(rel(&root, parent)?));
        }
        for entry in m["plugins"].as_array().into_iter().flatten() {
            let Some(s) = entry["source"].as_str() else {
                continue;
            };
            let origin = if s == "." || s.starts_with("./") {
                Some(base)
            } else if !s.contains('/') {
                prefix.as_deref()
            } else {
                None
            };
            if let Some(origin) = origin {
                if let Some(path) = local(&root, origin, s, true) {
                    let parent_rel = rel(&root, origin)?;
                    let path_rel = rel(&root, &path)?;
                    if origin == base {
                        refs.insert(s.into(), json!(path_rel));
                    } else {
                        claude_paths.entry(parent_rel).or_insert_with(|| json!({}))[s] =
                            json!(path_rel);
                    }
                    roots.insert(path.clone());
                    observe(
                        &root,
                        &path,
                        &mut known,
                        &mut exists,
                        &mut symlink,
                        &mut dirs,
                    )?;
                    for x in [
                        path.join(".claude-plugin"),
                        path.join(".claude-plugin/plugin.json"),
                    ] {
                        observe(&root, &x, &mut known, &mut exists, &mut symlink, &mut dirs)?;
                    }
                }
            }
        }
        claude_paths
            .entry(r)
            .or_insert_with(|| json!({}))
            .as_object_mut()?
            .extend(refs);
    }
    for dir in enabled("cursor")
        .then(|| root.join(".cursor-plugin"))
        .into_iter()
        .chain(cursor_dirs.iter().cloned())
    {
        let base = dir.parent()?;
        let r = rel(&root, base)?;
        let market = dir.join("marketplace.json");
        let p = dir.join("plugin.json");
        entries.insert(rel(&root, &market)?, json!(path_exists(&market)));
        entries.insert(rel(&root, &p)?, json!(path_exists(&p)));
        let mut children = Map::new();
        let m = if local(&root, base, ".cursor-plugin/marketplace.json", false).is_some() {
            config(&root, &market, 1024 * 1024).0
        } else {
            Value::Null
        };
        manifests.insert(rel(&root, &market)?, m.clone());
        for e in m["plugins"].as_array().into_iter().flatten().take(128) {
            let Some(s) = e["source"].as_str() else {
                continue;
            };
            let Some(sub) = local(&root, base, s, false) else {
                continue;
            };
            let p = sub.join(".cursor-plugin/plugin.json");
            let Some(relpath) = rel(base, &p) else {
                continue;
            };
            if local(&root, base, &relpath, false).is_none() || !p.is_file() {
                continue;
            }
            entries.insert(rel(&root, &p)?, json!(path_exists(&p)));
            children.insert(s.into(), json!(rel(&root, &p)?));
        }
        cursor_children.insert(r, Value::Object(children));
    }
    for base in roots {
        if enabled("codex") {
            let code = base.join(".codex-plugin/plugin.json");
            exists.insert(rel(&root, &code)?, json!(code.exists()));
        }
        if !enabled("opencode") {
            continue;
        }
        for p in [
            base.join("package.json"),
            base.join(".opencode/package.json"),
        ] {
            let pkg_root = if p.parent()?.file_name().is_some_and(|n| n == ".opencode")
                && p.parent()? != root
            {
                p.parent()?.parent()?
            } else {
                p.parent()?
            };
            let name = rel(&root, &p)?;
            gui.insert(
                name.clone(),
                json!(safe_file(&root, &pkg_root.join("gui/plugin.toml"))),
            );
            known.insert(name.clone(), json!(safe_file(&root, &p)));
            if !manifests.contains_key(&name) {
                let (m, _) = config(&root, &p, 1024 * 1024);
                manifests.insert(name, m);
            }
        }
    }
    let kimi_dirs = all_dirs("kimi", ".kimi-plugin");
    for p in &kimi_dirs {
        let m = p.join("plugin.json");
        known.insert(rel(&root, &m)?, json!(safe_file(&root, &m)));
    }
    let observation = json!({"op":"discovery","ecosystem":d["ecosystem"],"files":names,"manifests":manifests,"exists":exists,"safe_regular":known,"symlink":symlink,"directory":dirs,"gui":gui,"entry_exists":entries,"claude_paths":claude_paths,"cursor_children":cursor_children,
        "mcp_readable":mcp,"fastmcp":d["fastmcp"],"kimi_dirs":kimi_dirs.iter().map(|p|rel(&root,p)).collect::<Option<Vec<_>>>()?,
        "cursor_dirs":cursor_dirs.iter().map(|p|rel(&root,p)).collect::<Option<Vec<_>>>()?,
        "opencode_dirs":all_dirs("opencode", ".opencode").iter().map(|p|rel(&root,p)).collect::<Option<Vec<_>>>()?});
    let mut result = super::discovery::detect(&observation);
    for row in result.as_array_mut()? {
        if let (Some(market), Some(i)) = (
            row["marketplace_manifest"].as_str(),
            row["entry_index"].as_u64(),
        ) {
            let entry = raw_market
                .get(market)?
                .get("plugins")?
                .as_list()?
                .get(i as usize)?;
            let mut raw = String::new();
            super::manifest_parse::serialize(entry, &mut raw);
            row["entry_json"] = json!(raw);
        }
    }
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn an_uninspectable_marketplace_candidate_is_not_a_missing_manifest() {
        assert!(unsafe_or_uninspectable(Err(
            std::io::ErrorKind::PermissionDenied.into()
        )));
        assert!(unsafe_or_uninspectable(Err(
            std::io::ErrorKind::Other.into()
        )));
        assert!(!unsafe_or_uninspectable(Err(
            std::io::ErrorKind::NotFound.into()
        )));
        let facts = json!({"ecosystem":"claude","files":[".claude-plugin/marketplace.json"],
            "manifests":{".claude-plugin/marketplace.json":{"plugins":[{"name":"unavailable","source":"./unavailable"},{"name":"available","source":"./available"}]}},
            "claude_paths":{"":{"./unavailable":"unavailable","./available":"available"}},
            "directory":{"unavailable":true,"available":true},
            "symlink":{"unavailable/.claude-plugin":unsafe_or_uninspectable(Err(std::io::ErrorKind::PermissionDenied.into()))}});
        let candidates = super::super::discovery::detect(&facts);
        assert_eq!(candidates.as_array().unwrap().len(), 2);
        assert_eq!(candidates[0]["kind"], "marketplace");
        assert_eq!(candidates[1]["root"], "available");
    }
    #[test]
    fn targeted_skill_does_not_read_unrelated_large_package() {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        fs::write(root.join("SKILL.md"), "# fixture").unwrap();
        let other = fs::File::create(root.join("package.json")).unwrap();
        other.set_len(257 * 1024 * 1024).unwrap();
        let request =
            json!({"root":super::super::path_codec::encode(root.as_os_str()),"ecosystem":"skill"});
        let result = run(&request).unwrap();
        assert_eq!(result.as_array().unwrap().len(), 1);
        assert_eq!(result[0]["ecosystem"], "skill");
    }
    #[test]
    fn missing_and_non_directory_roots_return_no_candidates() {
        let temp = tempfile::tempdir().unwrap();
        let missing = temp.path().join("missing");
        let fixture = temp.path().join("file");
        fs::write(&fixture, "fixture").unwrap();
        for root in [missing, fixture] {
            let request = json!({"root":super::super::path_codec::encode(root.as_os_str()),"ecosystem":"skill"});
            assert_eq!(run(&request), Some(json!([])));
            assert_eq!(super::super::fs_dedupe::run(&request), Some(json!([])));
        }
    }
    #[cfg(unix)]
    #[test]
    fn linked_discovery_root_cannot_expose_candidates() {
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("target");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("SKILL.md"), "# skill").unwrap();
        let link = temp.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let request =
            json!({"root":super::super::path_codec::encode(link.as_os_str()),"ecosystem":"skill"});
        assert_eq!(run(&request), Some(json!([])));
        assert_eq!(super::super::fs_dedupe::run(&request), Some(json!([])));
    }
    #[test]
    fn cursor_permission_denial_is_unchecked_component_not_invalid_manifest() {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        fs::write(root.join("mcp.json"), "{}").unwrap();
        let target = local_with(&root, &root, "mcp.json", false, |p| {
            if p == root.join("mcp.json") {
                Err(std::io::ErrorKind::PermissionDenied.into())
            } else {
                fs::symlink_metadata(p)
            }
        });
        assert!(target.is_none());
        let result = super::super::cursor::parse(
            &json!({"manifest":{"name":"forecast","mcpServers":"mcp.json"},"targets":{},"json_files":{},"walk_complete":true}),
        );
        assert_eq!(result["manifest_parse_error"], false);
        assert_eq!(result["metadata"]["components_incomplete"], "true");
    }
}
