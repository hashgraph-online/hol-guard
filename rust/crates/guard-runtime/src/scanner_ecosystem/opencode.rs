use super::{fields, names, text};
use serde_json::{json, Map, Value};
fn merge(base: &mut Map<String, Value>, layer: &Map<String, Value>) {
    for (key, value) in layer {
        match (base.get_mut(key), value) {
            (Some(Value::Object(old)), Value::Object(new)) => merge(old, new),
            (Some(Value::Array(old)), Value::Array(new))
                if matches!(key.as_str(), "plugin" | "plugins") =>
            {
                old.extend(new.iter().cloned())
            }
            _ => {
                base.insert(key.clone(), value.clone());
            }
        }
    }
}
fn declared(m: &Value) -> bool {
    [
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
    ]
    .iter()
    .any(|field| {
        m[*field].as_object().is_some_and(|d| {
            d.contains_key("@opencode/plugin") || d.contains_key("@opencode-ai/plugin")
        })
    })
}
fn meta_value<'a>(m: &'a Value, key: &str) -> Option<&'a str> {
    let value = &m[key];
    if value.is_object() {
        match key {
            "repository" => text(&value["url"]),
            "license" => text(&value["type"]),
            _ => None,
        }
    } else {
        text(value)
    }
}
fn choose<'a>(a: &'a Value, b: &'a Value, key: &str) -> Option<&'a str> {
    text(&a[key]).or_else(|| text(&b[key]))
}
pub fn parse(d: &Value) -> Value {
    let mut manifest = Map::new();
    let mut errors = vec![];
    let mut sources = Map::new();
    let mut mcp_source = Value::Null;
    let mut config_path = Value::Null;
    if let Some(layers) = d["layers"].as_array() {
        for item in layers {
            let path = item["path"].clone();
            config_path = path.clone();
            let Some(layer) = item["manifest"]
                .as_object()
                .filter(|_| item["error"].is_null())
            else {
                errors.push(json!([
                    path,
                    text(&item["error"]).unwrap_or("invalid-json")
                ]));
                continue;
            };
            for key in ["plugin", "plugins"] {
                let Some(current) = layer.get(key) else {
                    continue;
                };
                let prior = manifest.get(key);
                let mut next = Map::new();
                if let Some(items) = current.as_array() {
                    let offset = prior.and_then(Value::as_array).map(Vec::len).unwrap_or(0);
                    if offset > 0 {
                        next = sources
                            .get(key)
                            .and_then(Value::as_object)
                            .cloned()
                            .unwrap_or_default();
                    }
                    for index in 0..items.len() {
                        next.insert((index + offset).to_string(), path.clone());
                    }
                } else if let Some(items) = current.as_object() {
                    if prior.is_some_and(Value::is_object) {
                        next = sources
                            .get(key)
                            .and_then(Value::as_object)
                            .cloned()
                            .unwrap_or_default();
                    }
                    for name in items.keys() {
                        next.insert(name.clone(), path.clone());
                    }
                }
                sources.insert(key.into(), Value::Object(next));
            }
            if layer.contains_key("mcp") {
                mcp_source = path;
            }
            merge(&mut manifest, layer);
        }
    }
    let merged = Value::Object(manifest);
    let package = d["package_manifest"]
        .as_object()
        .cloned()
        .map(Value::Object)
        .unwrap_or_else(|| json!({}));
    let package_path = &d["package_path"];
    let mut manifest_path = d["manifest_path"].clone();
    let package_error = if !package_path.is_null()
        && !d["package_manifest"].is_object()
        && (manifest_path == *package_path || d["gui_manifest"] == true)
    {
        json!("invalid-json")
    } else {
        Value::Null
    };
    if package.as_object().is_some_and(|m| !m.is_empty())
        && !package_path.is_null()
        && (declared(&package) || d["gui_manifest"] == true)
    {
        manifest_path = package_path.clone()
    }
    let (primary, secondary) = if text(&manifest_path)
        .is_some_and(|p| p.rsplit(['/', '\\']).next() == Some("package.json"))
    {
        (&package, &merged)
    } else {
        (&merged, &package)
    };
    let meta = Map::from_iter(
        ["description", "repository", "license", "homepage"]
            .into_iter()
            .filter_map(|k| {
                meta_value(primary, k)
                    .or_else(|| meta_value(secondary, k))
                    .map(|v| (k.into(), json!(v)))
            }),
    );
    let mut c = Map::new();
    if d["commands_dir"] == true {
        c.insert("commands".into(), d["command_paths"].clone());
    }
    let mut modules: Vec<_> = d["module_paths"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(text)
        .filter(|p| {
            p.rsplit(['/', '\\'])
                .next()
                .and_then(|name| name.rsplit_once('.'))
                .is_some_and(|(stem, extension)| {
                    !stem.is_empty() && matches!(extension, "js" | "ts" | "tsx" | "mjs" | "cjs")
                })
        })
        .collect();
    modules.sort_unstable();
    if !modules.is_empty() {
        c.insert("plugin_modules".into(), json!(modules));
    }
    if merged["mcp"].is_object() {
        c.insert("mcp_servers".into(), json!(names(&merged["mcp"])));
    }
    let mut out = fields(
        choose(primary, secondary, "name"),
        choose(primary, secondary, "version"),
        meta,
        c,
        &merged,
        json!([]),
    );
    out["manifest_path"] = manifest_path;
    out["manifest_parse_error"] = json!(!errors.is_empty() || !package_error.is_null());
    out["manifest_parse_error_reason"] = errors
        .last()
        .map(|x| x[1].clone())
        .unwrap_or_else(|| package_error.clone());
    out["config_errors"] = json!(errors);
    out["plugin_sources"] = Value::Object(sources);
    out["mcp_source"] = mcp_source;
    out["config_path"] = config_path;
    out["package_manifest_error"] = package_error;
    out
}
