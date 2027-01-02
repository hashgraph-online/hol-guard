use super::{fields, nonempty, text};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
fn event_map(v: &Value) -> bool {
    v.as_object()
        .is_some_and(|m| m.values().all(Value::is_array))
}
pub fn recognized(m: &Value) -> bool {
    let Some(version) = text(&m["$schema"])
        .and_then(|s| s.strip_prefix("https://agent-plugins.org/schemas/"))
        .and_then(|s| s.strip_suffix("/plugin.schema.json"))
    else {
        return false;
    };
    let parts = version.split('.').collect::<Vec<_>>();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}
fn resource<'a>(d: &'a Value, v: &Value) -> Option<&'a str> {
    let path = v.as_str()?;
    // This is a captured result of the historic path authority observation; the
    // full native path boundary must replace it before integration.
    d["allowed_sources"][path].as_str()
}
fn apps(m: &Value) -> bool {
    m["apps"].as_object().is_some_and(|apps| {
        apps.values().all(|a| {
            a.is_object()
                && a["id"].is_string()
                && (a["category"].is_null() || a["category"].is_string())
        })
    })
}
fn skill(path: &str, m: &Value) -> bool {
    path.rsplit('/').next() == Some("SKILL.md")
        && nonempty(&m["name"]).is_some()
        && nonempty(&m["description"]).is_some()
}
pub fn parse(d: &Value) -> Value {
    let m = &d["manifest"];
    let mut components = Map::new();
    let mut declarations = Vec::new();
    let mut unchecked = Vec::new();
    let mut hook_count = 0;
    let settings;
    let mut source = Value::Null;
    let overlay_unchecked;
    if m["extensions"]["com.openai"].is_object() {
        settings = &m["extensions"]["com.openai"];
        source = json!("plugin.json");
        overlay_unchecked = false;
    } else if d["overlay_present"] == true {
        settings = &d["overlay"];
        source = json!(".codex-plugin/plugin.json");
        overlay_unchecked = !settings.is_object();
    } else {
        settings = &Value::Null;
        overlay_unchecked = false;
    }
    if overlay_unchecked {
        unchecked.push("compatibility manifest");
    } else if settings.get("hooks").is_some() || d["default_hooks_present"] == true {
        let default = json!("./hooks/hooks.json");
        let declaration = settings.get("hooks").unwrap_or(&default);
        let values = declaration
            .as_array()
            .map(|a| a.iter().collect::<Vec<_>>())
            .unwrap_or_else(|| vec![declaration]);
        let capped = values.iter().take(64).copied().collect::<Vec<_>>();
        if capped.iter().any(|s| s.is_string()) && capped.iter().any(|s| s.is_object()) {
            hook_count = values.len();
        } else {
            hook_count = values.len() - capped.len();
            let mut seen = BTreeSet::new();
            let mut files = Vec::new();
            for v in capped {
                if let Some(o) = v.as_object() {
                    if event_map(&v["hooks"]) {
                        declarations.push(json!({"hooks":v["hooks"]}));
                        continue;
                    }
                    if o.keys().all(|k| k == "description")
                        && (v["description"].is_null() || v["description"].is_string())
                    {
                        continue;
                    }
                }
                if let Some(p) = resource(d, v) {
                    if seen.contains(p) {
                        continue;
                    }
                    let events = &d["json_files"][p]["hooks"];
                    if event_map(events) {
                        seen.insert(p);
                        files.push(p);
                        declarations.push(json!({"hooks":events}));
                        continue;
                    }
                }
                hook_count += 1;
            }
            if !files.is_empty() {
                components.insert("hooks".into(), json!(files));
            }
        }
    }
    for (field, component) in [
        ("apps", "openai_app_mapping"),
        ("onboardingSkill", "openai_onboarding_skill"),
    ] {
        if let Some(v) = settings.get(field) {
            let valid = resource(d, v).filter(|p| {
                if field == "apps" {
                    apps(&d["json_files"][p])
                } else {
                    skill(p, &d["skill_metadata"][p])
                }
            });
            if let Some(path) = valid {
                components.insert(component.into(), json!([path]));
            } else {
                unchecked.push(field);
            }
        }
    }
    if hook_count > 0 && unchecked.is_empty() && settings.get("hooks").is_none() {
        source = json!("hooks/hooks.json");
    }
    for name in ["skills", "assets"] {
        if d["directories"][name] == true {
            components.insert(name.into(), json!([name]));
        }
    }
    if d["mcp_present"] == true {
        components.insert("mcp_files".into(), json!(["mcp.json"]));
        declarations.push(d["mcp"].clone());
    }
    if components.contains_key("skills") {
        for meta in d["portable_skill_metadata"]
            .as_array()
            .into_iter()
            .flatten()
            .take(1000)
        {
            if meta.is_null() {
                continue;
            }
            declarations.push(Value::Object(
                super::other::CAPABILITIES
                    .iter()
                    .filter_map(|k| meta.get(*k).map(|v| ((*k).into(), v.clone())))
                    .collect(),
            ));
        }
    }
    let mut out = fields(
        text(&m["name"]),
        text(&m["version"]),
        Map::new(),
        components,
        m,
        json!(declarations),
    );
    out["openai_hook_sources_unchecked"] = json!(hook_count);
    out["openai_settings_unchecked"] = json!(unchecked);
    out["openai_settings_source"] = source;
    out
}

/// Preserve exact values from the same bounded component reads.
pub fn raw_components(
    d: &Value,
    settings: &super::pyjson::PyVal,
    files: &std::collections::BTreeMap<String, super::pyjson::PyVal>,
    mcp: &super::pyjson::PyVal,
    portable: &[super::pyjson::PyVal],
) -> String {
    use super::pyjson::PyVal;
    let mut out = Vec::new();
    let overlay_unchecked = d["manifest"]["extensions"]["com.openai"]
        .as_object()
        .is_none()
        && d["overlay_present"] == true
        && !d["overlay"].is_object();
    if !overlay_unchecked && (settings.get("hooks").is_some() || d["default_hooks_present"] == true)
    {
        let default = PyVal::Str("./hooks/hooks.json".into());
        let v = settings.get("hooks").unwrap_or(&default);
        let single = [v.clone()];
        let vals = v.as_list().unwrap_or(&single);
        let capped = &vals[..vals.len().min(64)];
        if !(capped.iter().any(|v| v.as_str().is_some())
            && capped.iter().any(|v| v.as_dict().is_some()))
        {
            let event_map = |v: &PyVal| {
                v.as_dict()
                    .is_some_and(|m| m.iter().all(|(_, v)| v.as_list().is_some()))
            };
            let mut seen = BTreeSet::new();
            for v in capped {
                if let Some(events) = v.get("hooks").filter(|v| event_map(v)) {
                    out.push(PyVal::Dict(vec![("hooks".into(), events.clone())]));
                    continue;
                }
                let Some(path) = v.as_str().and_then(|s| d["allowed_sources"][s].as_str()) else {
                    continue;
                };
                if seen.contains(path) {
                    continue;
                }
                if let Some(events) = files
                    .get(path)
                    .and_then(|v| v.get("hooks"))
                    .filter(|v| event_map(v))
                {
                    seen.insert(path);
                    out.push(PyVal::Dict(vec![("hooks".into(), events.clone())]));
                }
            }
        }
    }
    if d["mcp_present"] == true {
        out.push(mcp.clone())
    }
    if d["directories"]["skills"] == true {
        for meta in portable.iter().take(1000) {
            out.push(PyVal::Dict(
                super::other::CAPABILITIES
                    .iter()
                    .filter_map(|k| meta.get(k).map(|v| ((*k).into(), v.clone())))
                    .collect(),
            ));
        }
    }
    super::raw_value::serialize(&PyVal::List(out))
}
