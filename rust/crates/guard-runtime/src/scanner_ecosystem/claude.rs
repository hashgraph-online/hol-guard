use serde_json::{json, Map, Value};
use std::collections::BTreeSet;

const COMPONENTS: &[(&str, &str, &str, &str)] = &[
    ("commands", "commands", ".md", "commands"),
    ("agents", "agents", ".md", "agents"),
    ("outputStyles", "output-styles", ".md", "output_styles"),
    ("themes", "themes", ".json", "themes"),
];
const DECLARED: &[&str] = &[
    "commands",
    "agents",
    "outputStyles",
    "themes",
    "skills",
    "hooks",
];
const DISPLAY: &[&str] = &[
    "displayName",
    "description",
    "author",
    "homepage",
    "repository",
    "license",
    "keywords",
    "defaultEnabled",
];

fn object(v: &Value) -> Map<String, Value> {
    v.as_object().cloned().unwrap_or_default()
}
fn truth(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64() != Some(0.),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
    }
}
pub(super) fn values<'a>(field: &str, value: &'a Value) -> Vec<&'a Value> {
    if field == "commands" {
        if let Some(m) = value.as_object() {
            return m
                .values()
                .filter_map(|v| v.as_object().and_then(|m| m.get("source")))
                .collect();
        }
    }
    value
        .as_array()
        .map(|a| a.iter().collect())
        .unwrap_or_else(|| vec![value])
}
fn relative(value: &str) -> Option<String> {
    if value.starts_with('/') || value.contains(['\\', '\0']) {
        return None;
    }
    let mut result = Vec::new();
    for p in value.split('/') {
        if p.is_empty() || p == "." {
            continue;
        }
        if p == ".."
            || [
                "node_modules",
                ".git",
                ".venv",
                "venv",
                "dist",
                "__pycache__",
            ]
            .contains(&p)
            || (p.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                && p.as_bytes().get(1) == Some(&b':'))
        {
            return None;
        }
        result.push(p);
    }
    Some(result.join("/"))
}
fn contains(d: &Value, kind: &str, path: &str) -> bool {
    d[kind]
        .as_array()
        .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(path)))
}
fn walk(d: &Value, dir: &str, suffix: &str) -> Vec<String> {
    d["walks"][dir]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|p| {
            if suffix == "SKILL.md" {
                p.rsplit('/').next() == Some(suffix)
            } else {
                p.ends_with(suffix)
            }
        })
        .map(str::to_owned)
        .collect()
}
fn instr(d: &Value, field: &str, suffix: &str, declarations: [&Value; 2]) -> Vec<String> {
    let mut result = BTreeSet::new();
    for value in declarations.into_iter().flat_map(|v| values(field, v)) {
        let Some(v) = value
            .as_str()
            .filter(|v| v.starts_with("./") || (field == "skills" && *v == "."))
        else {
            continue;
        };
        let Some(path) = relative(v) else { continue };
        if contains(d, "safe_dirs", &path) && field == "skills" {
            let skill = if path.is_empty() {
                "SKILL.md".into()
            } else {
                format!("{path}/SKILL.md")
            };
            if contains(d, "safe_files", &skill) {
                result.insert(skill);
                continue;
            }
            result.extend(walk(d, &path, "SKILL.md").into_iter().filter(|p| {
                let tail = if path.is_empty() {
                    p.as_str()
                } else {
                    p.strip_prefix(&format!("{path}/")).unwrap_or("")
                };
                tail.split('/').count() == 2
            }));
        } else if contains(d, "safe_dirs", &path)
            && ["commands", "outputStyles", "themes"].contains(&field)
        {
            result.extend(walk(d, &path, suffix));
        } else if field != "skills" && contains(d, "safe_files", &path) && path.ends_with(suffix) {
            result.insert(path);
        }
    }
    result.into_iter().collect()
}
fn json_paths(d: &Value, field: &str, raw: &Value) -> Vec<String> {
    let mut paths = Vec::new();
    for v in values(field, raw) {
        let Some(p) = v
            .as_str()
            .filter(|v| v.starts_with("./"))
            .and_then(relative)
        else {
            continue;
        };
        let name = p.rsplit('/').next().unwrap_or("");
        if name.ends_with(".json")
            && name.rfind('.').is_some_and(|i| i > 0)
            && contains(d, "safe_files", &p)
            && !paths.contains(&p)
        {
            paths.push(p)
        }
    }
    paths
}
fn events(v: &Value) -> bool {
    v.as_object()
        .is_some_and(|m| m.values().all(Value::is_array))
}
fn append(out: &mut Map<String, Value>, v: &Value) {
    if !events(v) {
        return;
    }
    for (k, a) in v.as_object().unwrap() {
        let dst = out.entry(k.clone()).or_insert_with(|| json!([]));
        dst.as_array_mut()
            .unwrap()
            .extend(a.as_array().unwrap().iter().cloned());
    }
}
fn hooks(d: &Value, base: &Value, entry: &Value) -> (Map<String, Value>, Vec<String>) {
    let default = "hooks/hooks.json";
    let mut files = Vec::new();
    let mut all = Map::new();
    if contains(d, "safe_files", default) {
        files.push(default.into());
        append(&mut all, &d["json_files"][default]["hooks"]);
    }
    let mut declarations = Map::new();
    for v in values("hooks", base) {
        if v.is_object() {
            append(&mut declarations, v)
        } else {
            for p in json_paths(d, "hooks", v) {
                if !files.contains(&p) {
                    append(&mut declarations, &d["json_files"][&p]["hooks"]);
                    files.push(p)
                }
            }
        }
    }
    if events(entry) {
        declarations.extend(object(entry))
    }
    append(&mut all, &Value::Object(declarations));
    (all, files)
}
pub fn parse(d: &Value) -> Value {
    let entry = &d["entry"];
    let has_entry = truth(entry);
    let overlay_exists = has_entry && d["overlay"] == true;
    let mut manifest = if has_entry && !overlay_exists {
        object(entry)
    } else {
        object(&d["manifest"])
    };
    let declared: Map<String, Value> = DECLARED
        .iter()
        .filter_map(|k| entry.get(*k).map(|v| ((*k).into(), v.clone())))
        .collect();
    let strict = entry.get("strict").unwrap_or(&Value::Bool(true));
    let overlay = if overlay_exists && strict == &Value::Bool(true) {
        Value::Object(declared.clone())
    } else {
        json!({})
    };
    let conflicts = if overlay_exists && strict == &Value::Bool(false) {
        DECLARED
            .iter()
            .filter(|k| declared.contains_key(**k))
            .copied()
            .collect::<Vec<_>>()
    } else {
        vec![]
    };
    if overlay_exists {
        for k in DISPLAY {
            if let Some(v) = entry.get(*k) {
                manifest.insert((*k).into(), v.clone());
            }
        }
        if let Some(v) = entry.get("version") {
            manifest.entry("version").or_insert_with(|| v.clone());
        }
    }
    let name = manifest
        .get("name")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let version = manifest
        .get("version")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let metadata = super::metadata(
        &Value::Object(manifest.clone()),
        &["description", "homepage", "repository", "license"],
    );
    let mut components = Map::new();
    let (mut policies, mut inline, mut claims) = (Map::new(), vec![], Map::new());
    let mut invalid = false;
    let mut entry_name = None;
    if d["marketplace"] != true {
        if let Some(v) = manifest
            .get("experimental")
            .and_then(|v| v.get("themes"))
            .cloned()
        {
            manifest.insert("themes".into(), v);
        }
        for (field, dir, suffix, key) in COMPONENTS {
            if manifest.contains_key(*field) || overlay.get(*field).is_some() {
                components.insert(
                    (*key).into(),
                    json!(instr(
                        d,
                        field,
                        suffix,
                        [
                            manifest.get(*field).unwrap_or(&Value::Null),
                            &overlay[*field]
                        ]
                    )),
                );
            } else if contains(d, "directory_exists", dir) {
                components.insert((*key).into(), json!(walk(d, dir, suffix)));
            }
        }
        let replace = d["same_marketplace_root"] == true
            && (overlay.get("skills").is_some()
                || (!overlay_exists && entry.get("skills").is_some()));
        let mut skills = None;
        if contains(d, "directory_exists", "skills") && !replace {
            skills = Some(walk(d, "skills", "SKILL.md"));
        } else if d["single"] == true
            && !manifest.contains_key("skills")
            && overlay.get("skills").is_none()
            && contains(d, "safe_files", "SKILL.md")
        {
            skills = Some(vec!["SKILL.md".into()]);
        }
        let declared_skills = instr(
            d,
            "skills",
            "SKILL.md",
            [
                manifest.get("skills").unwrap_or(&Value::Null),
                &overlay["skills"],
            ],
        );
        if !declared_skills.is_empty() {
            let union: BTreeSet<String> = skills
                .unwrap_or_default()
                .into_iter()
                .chain(declared_skills)
                .collect();
            skills = Some(union.into_iter().collect());
        }
        if let Some(s) = skills {
            components.insert("skills".into(), json!(s));
        }
        invalid = entry.get("hooks").is_some() && !events(&entry["hooks"]);
        let base = if has_entry && !overlay_exists {
            &Value::Null
        } else {
            manifest.get("hooks").unwrap_or(&Value::Null)
        };
        let entry_hooks = if invalid {
            &Value::Null
        } else if overlay_exists {
            &overlay["hooks"]
        } else {
            &entry["hooks"]
        };
        let (h, files) = hooks(d, base, entry_hooks);
        if !h.is_empty() || manifest.contains_key("hooks") {
            manifest.insert("hooks".into(), Value::Object(h));
        }
        if !files.is_empty() {
            components.insert("hooks".into(), json!(files));
        }
        for (field, key, default) in [
            ("mcpServers", "mcp_servers", ".mcp.json"),
            ("lspServers", "lsp_servers", ".lsp.json"),
        ] {
            let mut files = json_paths(d, field, manifest.get(field).unwrap_or(&Value::Null));
            if contains(d, "safe_files", default) {
                files.retain(|p| p != default);
                files.insert(0, default.into());
            }
            if !files.is_empty() {
                components.insert(key.into(), json!(files));
            }
        }
        for (kind, field) in [
            ("hooks", "hooks"),
            ("mcp_servers", "mcpServers"),
            ("lsp_servers", "lspServers"),
            ("user_config", "userConfig"),
            ("channels", "channels"),
        ] {
            if manifest.get(field).is_some_and(truth) {
                inline.push(kind);
            }
        }
        claims = object(&overlay);
        claims.remove("hooks");
        let p = if has_entry {
            entry.get("strict")
        } else {
            manifest.get("strict")
        };
        if let Some(b) = p.and_then(Value::as_bool) {
            policies.insert("strict".into(), json!(if b { "true" } else { "false" }));
        }
        entry_name = entry["name"].as_str();
    }
    json!({"name":name,"version":version,"metadata":metadata,"components":components,"policies":policies,"raw_manifest":manifest,
        "component_manifests":if claims.is_empty(){vec![]}else{vec![claims]},
        "marketplace_entry_name":entry_name,"marketplace_conflicting_components":if d["marketplace"]==true{vec![]}else{conflicts},"marketplace_hooks_invalid":invalid,"inline_components":inline})
}

#[path = "claude_raw.rs"]
mod raw;
pub use raw::raw_projection;
