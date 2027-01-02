use super::{
    fs_discovery::{config, py_value, rel, safe_file},
    manifest_parse,
    pyjson::{parse_escaping_lone_surrogates, PyVal},
    walk,
};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
fn overlay(base: &mut Vec<(String, PyVal)>, layer: &[(String, PyVal)]) {
    for (k, v) in layer {
        if let Some((_, old)) = base.iter_mut().find(|(a, _)| a == k) {
            match (old, v) {
                (PyVal::Dict(a), PyVal::Dict(b)) => overlay(a, b),
                (PyVal::List(a), PyVal::List(b)) if matches!(k.as_str(), "plugin" | "plugins") => {
                    a.extend(b.iter().cloned())
                }
                (a, b) => *a = b.clone(),
            }
        } else {
            base.push((k.clone(), v.clone()));
        }
    }
}
fn declares(m: &Value) -> bool {
    [
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
    ]
    .iter()
    .any(|f| {
        m[*f].as_object().is_some_and(|o| {
            o.contains_key("@opencode/plugin") || o.contains_key("@opencode-ai/plugin")
        })
    })
}
fn gui(root: &Path, path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    let r = if parent.file_name().is_some_and(|n| n == ".opencode") && parent != root {
        parent.parent().unwrap_or(parent)
    } else {
        parent
    };
    safe_file(root, &r.join("gui/plugin.toml"))
}
fn package(root: &Path) -> Option<PathBuf> {
    [
        root.join("package.json"),
        root.join(".opencode/package.json"),
    ]
    .into_iter()
    .find(|p| {
        let (m, _) = config(root, p, 1024 * 1024);
        if m.is_object() {
            declares(&m) || gui(root, p)
        } else {
            safe_file(root, p) && gui(root, p)
        }
    })
}
pub fn run(root: &Path, d: &Value) -> Option<Value> {
    let original = super::fs_parse::manifest_path(root, &d["manifest"]);
    let mut layers: Vec<PathBuf> = d["config_layers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| super::fs_parse::manifest_path(root, v))
        .collect();
    if layers.is_empty() {
        if let Some(p) = original
            .as_ref()
            .filter(|p| p.file_name().is_some_and(|n| n != "package.json"))
        {
            layers.push(p.clone());
        }
    }
    let mut parsed = Vec::new();
    let mut merged = Vec::new();
    for p in layers {
        let path = rel(root, &p)?;
        let result = manifest_parse::read_and_parse(
            &json!({"root":super::path_codec::encode(root.as_os_str()),"candidate":super::path_codec::encode(p.as_os_str()),"limit":2*1024*1024,"jsonc":p.extension().is_some_and(|v|v=="jsonc")}),
        );
        let raw = result["raw"].as_str()?;
        let value = parse_escaping_lone_surrogates(raw).ok()?;
        if let PyVal::Dict(layer) = &value {
            if result["error"].is_null() {
                overlay(&mut merged, layer);
            }
        }
        parsed.push(json!({"path":path,"manifest":py_value(&value),"error":result["error"]}));
    }
    let package = original
        .as_ref()
        .filter(|p| p.file_name().is_some_and(|n| n == "package.json"))
        .cloned()
        .or_else(|| package(root));
    let commands = root.join(".opencode/commands");
    let paths: Vec<_> = walk::walk(root, &commands, "*.md", false)
        .iter()
        .map(|p| rel(root, p))
        .collect::<Option<_>>()?;
    let mods: Vec<_> = [
        root.join(".opencode/plugin"),
        root.join(".opencode/plugins"),
    ]
    .iter()
    .flat_map(|p| walk::walk(root, p, "*", false))
    .map(|p| rel(root, &p))
    .collect::<Option<_>>()?;
    let fact = json!({"layers":parsed,"package_path":package.as_ref().and_then(|p|rel(root,p)),"package_manifest":package.as_ref().map(|p|config(root,p,1024*1024).0),"gui_manifest":package.as_ref().is_some_and(|p|gui(root,p)),"manifest_path":original.as_ref().and_then(|p|rel(root,p)),"commands_dir":commands.is_dir(),"command_paths":paths,"module_paths":mods});
    let mut out = super::opencode::parse(&fact);
    let mut raw = String::new();
    manifest_parse::serialize(&PyVal::Dict(merged), &mut raw);
    out["raw_manifest_json"] = json!(raw);
    Some(out)
}
