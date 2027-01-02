use super::{
    fs_discovery::{config_with_raw, path_exists, py_value, rel},
    fs_parse::{manifest_path, root_relative, texts},
    pyjson::PyVal,
    raw_value, secure_io, skill_yaml, walk,
};
use serde_json::{json, Map, Value};
use std::path::Path;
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
        &json!({"manifest":py_value(&m),"manifest_name":path.as_ref().and_then(|p|p.file_name()).map(super::path_codec::encode),"root_name":super::path_codec::encode(root.file_name()?)}),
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
    let mut refs = vec!["./hooks/hooks.json"];
    for field in ["hooks", "apps", "onboardingSkill"] {
        texts(&settings[field], &mut refs);
    }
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
        if p.file_name().is_some_and(|n| n == "SKILL.md") {
            skill_metadata.insert(key, py_value(&meta(root, &p)?));
        } else if p.is_file() {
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
        for path in walk::walk(root, &skills, "SKILL.md", false)
            .into_iter()
            .filter(|p| p.parent().and_then(Path::parent) == Some(skills.as_path()))
            .take(1000)
        {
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
    Some(result)
}
