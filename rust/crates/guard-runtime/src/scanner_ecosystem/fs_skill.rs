use super::{
    fs_discovery::{config_with_raw, path_exists, py_value, rel},
    fs_parse::{manifest_path, root_relative},
    pyjson::PyVal,
    raw_value, secure_io, skill_yaml,
};
use serde_json::{json, Map, Value};
use std::{
    fs,
    path::{Path, PathBuf},
};
const TYPED_KEY: &str = "__hol_skill_typed_v1";

fn meta(root: &Path, path: &Path) -> Option<PyVal> {
    // Ordinary malformed/missing UTF-8 skill frontmatter has no metadata;
    // unrepresentable alias/budget errors are not mistaken for no declarations.
    let Ok(bytes) = secure_io::read(root, path, 1024 * 1024) else {
        return Some(PyVal::Dict(Vec::new()));
    };
    let Ok(s) = String::from_utf8(bytes) else {
        return Some(PyVal::Dict(Vec::new()));
    };
    skill_yaml::parse_raw(&s).ok()
}
pub fn standalone(root: &Path, d: &Value) -> Option<Value> {
    let path = manifest_path(root, &d["manifest"]);
    let m = if let Some(path) = path.as_ref() {
        meta(root, path)?
    } else {
        PyVal::Dict(Vec::new())
    };
    let mut result = super::other::skill(
        &json!({"manifest":py_value(&m),"manifest_name":path.as_ref().and_then(|p|p.file_name()).map(super::path_codec::encode),"root_name":root.file_name().map(super::path_codec::encode).unwrap_or_default()}),
    );
    let mut fields = Vec::new();
    for k in ["name", "description", "license"] {
        if let Some(v) = m.get(k).filter(|v| {
            v.as_str().is_some_and(|s| {
                !s.trim_matches(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c))
                    .is_empty()
            })
        }) {
            fields.push((k.into(), v.clone()))
        }
    }
    for k in super::other::CAPABILITIES {
        if let Some(v) = m.get(k) {
            raw_value::put(&mut fields, (*k).into(), v.clone())
        }
    }
    result["raw_manifest_json"] = json!(raw_value::serialize(&PyVal::Dict(fields)));
    if let Some(typed) = m.get(TYPED_KEY) {
        result["typed_skill_manifest_json"] = json!(raw_value::serialize(typed));
    }
    Some(result)
}
pub fn agent(root: &Path, m: &Value, raw: &str) -> Option<Value> {
    let overlay = root.join(".codex-plugin/plugin.json");
    let overlay_present = path_exists(&overlay);
    let (overlay_manifest, _, overlay_raw) = if overlay_present {
        config_with_raw(root, &overlay, 1024 * 1024)
    } else {
        (Value::Null, false, None)
    };
    let original = raw_value::parse(raw)?;
    let settings = if m["extensions"]["com.openai"].is_object() {
        &m["extensions"]["com.openai"]
    } else {
        &overlay_manifest
    };
    let mut config_refs = Vec::new();
    let mut onboarding_refs = Vec::new();
    let default = json!("./hooks/hooks.json");
    let hook = settings.get("hooks").unwrap_or(&default);
    let single = [hook.clone()];
    let hooks = hook.as_array().map(Vec::as_slice).unwrap_or(&single);
    let capped = &hooks[..hooks.len().min(64)];
    let overlay_unchecked = !m["extensions"]["com.openai"].is_object()
        && overlay_present
        && !overlay_manifest.is_object();
    if !(overlay_unchecked
        || capped.iter().any(Value::is_string) && capped.iter().any(Value::is_object))
    {
        config_refs.extend(capped.iter().filter_map(Value::as_str));
    }
    if let Some(path) = settings["apps"].as_str() {
        config_refs.push(path);
    }
    if let Some(path) = settings["onboardingSkill"].as_str() {
        onboarding_refs.push(path);
    }
    let refs = config_refs
        .iter()
        .chain(onboarding_refs.iter())
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    let mut paths = Map::new();
    let mut json_files = Map::new();
    let mut raw_files = std::collections::BTreeMap::new();
    let mut skill_metadata = Map::new();
    for r in refs {
        if !r.starts_with("./") || r.contains(['\\', '\0']) || r.split('/').any(|p| p == "..") {
            continue;
        }
        let Some(p) = root_relative(root, r) else {
            continue;
        };
        let key = rel(root, &p)?;
        paths.insert(r.into(), json!(key));
        if onboarding_refs.contains(&r) && p.file_name().is_some_and(|n| n == "SKILL.md") {
            skill_metadata.insert(key.clone(), py_value(&meta(root, &p)?));
        }
        if config_refs.contains(&r) && p.is_file() {
            let (v, _, raw) = config_with_raw(root, &p, 1024 * 1024);
            json_files.insert(key.clone(), v);
            if let Some(v) = raw {
                raw_files.insert(key, v);
            }
        }
    }
    let skills = root.join("skills");
    let assets = root.join("assets");
    let skill_dir = skills.is_dir() && root_relative(root, "skills").is_some();
    let mut portable = Vec::new();
    if skill_dir && !skills.is_symlink() {
        let (paths, _, truncated) = portable_skill_observation(root);
        if truncated {
            return Some(json!({"required_evidence_unavailable":"portable-skill-walk-limit"}));
        }
        for path in paths.into_iter().take(1000) {
            portable.push(meta(root, &path)?);
        }
    }
    let mcp = root.join("mcp.json");
    let mcp_present = mcp.is_file() && root_relative(root, "mcp.json").is_some();
    let mcp_raw = if mcp_present {
        config_with_raw(root, &mcp, 2 * 1024 * 1024)
            .2
            .filter(|v| v.as_dict().is_some())
            .unwrap_or(PyVal::Dict(Vec::new()))
    } else {
        PyVal::Dict(Vec::new())
    };
    let mcp_data = py_value(&mcp_raw);
    let observed = json!({"manifest":m,"overlay_present":overlay_present,"overlay":overlay_manifest,"default_hooks_present":path_exists(&root.join("hooks/hooks.json")),
        "allowed_sources":paths,"json_files":json_files,"skill_metadata":skill_metadata,"directories":{"skills":skill_dir,"assets":assets.is_dir()&&root_relative(root,"assets").is_some()},
        "mcp_present":mcp_present,"mcp":mcp_data,"portable_skill_metadata":portable.iter().map(py_value).collect::<Vec<_>>()});
    let mut result = super::agent_plugins::parse(&observed);
    let raw_settings = original
        .get("extensions")
        .and_then(|v| v.get("com.openai"))
        .filter(|v| v.as_dict().is_some())
        .or(overlay_raw.as_ref())
        .unwrap_or(&PyVal::Null);
    let components = super::agent_plugins::raw_components(
        &observed,
        raw_settings,
        &raw_files,
        &mcp_raw,
        &portable,
    );
    result["component_manifests_json"] = json!(components);
    // Raw components emit the portable skill declarations last, in the same
    // bounded order as this observation. Identify by distance from the end;
    // never interpret marker-looking keys in arbitrary JSON declarations.
    let typed_components = portable
        .iter()
        .enumerate()
        .filter_map(|(index, meta)| {
            meta.get(TYPED_KEY).map(|typed| {
                PyVal::List(vec![
                    PyVal::Int((portable.len() - index).to_string()),
                    typed.clone(),
                ])
            })
        })
        .collect::<Vec<_>>();
    if !typed_components.is_empty() {
        result["typed_skill_components_json"] =
            json!(raw_value::serialize(&PyVal::List(typed_components)));
    }
    Some(result)
}

/// Portable skill ownership excludes links and unsafe subtrees without dropping other candidates.
pub(super) fn portable_skill_observation(root: &Path) -> (Vec<PathBuf>, bool, bool) {
    portable_skill_observation_with_limit(root, 100_000)
}
fn portable_skill_observation_with_limit(
    root: &Path,
    max_entries: usize,
) -> (Vec<PathBuf>, bool, bool) {
    let skills = root.join("skills");
    if !fs::symlink_metadata(&skills).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
        || !fs::canonicalize(&skills).is_ok_and(|p| p.starts_with(root))
    {
        return (vec![], true, false);
    }
    let mut pending = vec![skills.clone()];
    let mut paths = Vec::new();
    let mut unsafe_entries = false;
    let mut visited = 0usize;
    while let Some(dir) = pending.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            unsafe_entries = true;
            continue;
        };
        for entry in entries {
            visited += 1;
            if visited > max_entries {
                break;
            }
            let Ok(entry) = entry else {
                unsafe_entries = true;
                continue;
            };
            let path = entry.path();
            let Ok(kind) = entry.file_type() else {
                unsafe_entries = true;
                continue;
            };
            if kind.is_symlink() {
                if path.is_dir()
                    || !path.exists()
                    || entry.file_name() == "SKILL.md"
                        && !fs::canonicalize(&path).is_ok_and(|p| p.starts_with(root))
                {
                    unsafe_entries = true;
                }
            } else if kind.is_dir() {
                if fs::canonicalize(&path).is_ok_and(|p| p.starts_with(root)) {
                    pending.push(path)
                } else {
                    unsafe_entries = true
                }
            } else if kind.is_file()
                && entry.file_name() == "SKILL.md"
                && path.parent().and_then(Path::parent) == Some(skills.as_path())
            {
                if fs::canonicalize(&path).is_ok_and(|p| p.starts_with(root)) {
                    paths.push(path)
                } else {
                    unsafe_entries = true
                }
            }
        }
        if visited > max_entries {
            break;
        }
    }
    paths.sort_by_cached_key(|p| {
        super::pyjson::escaped_code_points(&super::path_codec::encode(p.as_os_str()))
            .collect::<Vec<_>>()
    });
    (paths, unsafe_entries, visited > max_entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn unsafe_sibling_does_not_hide_readable_portable_skill() {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        let external = tempfile::tempdir().unwrap();
        fs::write(external.path().join("SKILL.md"), "# external").unwrap();
        for name in ["safe", "unsafe"] {
            fs::create_dir_all(root.join("skills").join(name)).unwrap();
        }
        fs::write(root.join("skills/safe/SKILL.md"), "# local").unwrap();
        std::os::unix::fs::symlink(
            external.path().join("SKILL.md"),
            root.join("skills/unsafe/SKILL.md"),
        )
        .unwrap();
        let (paths, unsafe_entries, truncated) = portable_skill_observation(&root);
        assert!(!truncated);
        assert!(unsafe_entries);
        assert_eq!(paths, [root.join("skills/safe/SKILL.md")]);
    }
    #[test]
    fn bounded_portable_skill_walk_marks_truncation_separately() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let skills = root.join("skills");
        fs::create_dir_all(&skills).unwrap();
        for i in 0..4 {
            fs::write(skills.join(format!("decoy-{i}")), "").unwrap();
        }
        let (_, unsafe_entries, truncated) = portable_skill_observation_with_limit(&root, 2);
        assert!(!unsafe_entries);
        assert!(truncated);
        let (_, unsafe_entries, truncated) = portable_skill_observation_with_limit(&root, 4);
        assert!(!unsafe_entries);
        assert!(!truncated);
    }
    #[test]
    fn portable_typed_receipts_are_bound_to_their_component_positions() {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        for (name, declaration) in [("a", "tools: 2026-01-01"), ("b", "tools: [read]")] {
            let p = root.join("skills").join(name);
            fs::create_dir_all(&p).unwrap();
            fs::write(
                p.join("SKILL.md"),
                format!("---\nname: {name}\n{declaration}\n---\n"),
            )
            .unwrap();
        }
        let manifest = json!({"name":"fixture"});
        let result = agent(&root, &manifest, &manifest.to_string()).unwrap();
        let typed: Value =
            serde_json::from_str(result["typed_skill_components_json"].as_str().unwrap()).unwrap();
        assert_eq!(typed[0][0], 2);
        let components: Value =
            serde_json::from_str(result["component_manifests_json"].as_str().unwrap()).unwrap();
        assert_eq!(
            components[components.as_array().unwrap().len() - 1]["tools"],
            json!(["read"])
        );
    }
    #[test]
    fn hook_json_named_skill_markdown_and_real_source_limit() {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        let mut refs = vec!["./SKILL.md".to_owned()];
        fs::write(root.join("SKILL.md"), r#"{"hooks":{"PreToolUse":[]}}"#).unwrap();
        for i in 1..65 {
            let name = format!("hook-{i}.json");
            refs.push(format!("./{name}"));
            fs::write(root.join(name), r#"{"hooks":{"PreToolUse":[]}}"#).unwrap();
        }
        let manifest = json!({"name":"fixture","extensions":{"com.openai":{"hooks":refs}}});
        let result = agent(&root, &manifest, &manifest.to_string()).unwrap();
        let paths = result["components"]["hooks"].as_array().unwrap();
        assert_eq!(paths.len(), 64);
        assert_eq!(paths[0], "SKILL.md");
        assert_eq!(result["openai_hook_sources_unchecked"], 1);
        assert!(!paths.contains(&json!("hook-64.json")));
    }
    #[test]
    fn portable_skills_include_dist_and_preserve_neighbors() {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        for name in ["dist", "safe"] {
            let p = root.join("skills").join(name);
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("SKILL.md"), "# fixture").unwrap();
        }
        let (paths, unsafe_entries, truncated) = portable_skill_observation(&root);
        assert!(!truncated);
        assert!(!unsafe_entries);
        assert_eq!(
            paths,
            [
                root.join("skills/dist/SKILL.md"),
                root.join("skills/safe/SKILL.md")
            ]
        );
    }
}
