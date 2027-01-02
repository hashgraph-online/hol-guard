//! Compose native candidate discovery and existing canonical package precedence.
use super::{
    fs_discovery::{config, rel},
    fs_parse::root_relative,
    path_codec,
};
use serde_json::{json, Map, Value};
use std::{
    fs,
    path::{Path, PathBuf},
};
fn abs(root: &Path, v: &Value) -> Option<PathBuf> {
    let p = PathBuf::from(path_codec::decode(v.as_str()?)?);
    if p.is_absolute() {
        return None;
    }
    Some(root.join(p))
}
fn canonical(p: &Path) -> Option<String> {
    let path = fs::canonicalize(p).ok()?;
    Some(path_codec::encode(path.as_os_str()).replace(std::path::MAIN_SEPARATOR, "/"))
}
fn wrapper(root: &Path, manifest: &Path) -> Value {
    let (m, _) = config(root, manifest, 1024 * 1024);
    wrapper_kind(root, &m)
}
pub(crate) fn wrapper_kind(root: &Path, m: &Value) -> Value {
    let skill = m["skills"].as_str();
    let dir = root.join("skills");
    let accepted = skill.is_some_and(|s| root_relative(root, s).is_some());
    json!(super::wrapper::kind(
        &json!({"manifest":m,"custom_safe":skill.is_some_and(|s|s.starts_with("./")&&!s.strip_prefix("./").unwrap_or("").is_empty()&&!s[2..].starts_with(['/','\\'])&&!s[2..].split('/').any(|p|p==".."))&&accepted,
        "default_safe_existing":accepted&&dir.exists(),"default_dir":dir.is_dir(),"default_symlink":dir.is_symlink()})
    ))
}
fn portable_skills(root: &Path) -> Option<Vec<String>> {
    let path = root.join("skills");
    if path.is_symlink() || !path.is_dir() {
        return Some(vec![]);
    }
    // A linked directory or broken leaf invalidates the portable suppression
    // proof. No traversal of links is necessary.
    let mut pending = vec![path.clone()];
    while let Some(p) = pending.pop() {
        for e in fs::read_dir(p).ok()? {
            let e = e.ok()?;
            let ty = e.file_type().ok()?;
            let p = e.path();
            if ty.is_symlink() {
                if p.is_dir() || !p.exists() {
                    return Some(vec![]);
                }
            } else if ty.is_dir() {
                pending.push(p)
            }
        }
    }
    super::walk::walk(root, &path, "SKILL.md", false)
        .iter()
        .filter(|p| p.parent().and_then(Path::parent) == Some(path.as_path()))
        .take(1000)
        .map(|p| canonical(p))
        .collect()
}
pub fn run(d: &Value) -> Option<Value> {
    let root = fs::canonicalize(path_codec::decode(d["root"].as_str()?)?).ok()?;
    let candidates = super::fs_discovery::run(d)?;
    let rows = candidates.as_array()?;
    let mut facts = Vec::new();
    let mut portable = Map::new();
    for c in rows {
        let package = abs(&root, &c["root"])?;
        let r = canonical(&package)?;
        let manifest = abs(&root, &c["manifest"]);
        let market = abs(&root, &c["marketplace_manifest"]);
        let key = market.as_ref().or(manifest.as_ref());
        let eco = c["ecosystem"].as_str()?;
        if eco == "agent-plugins" {
            portable.insert(r.clone(), json!(portable_skills(&package)?));
        }
        let registry = eco == "mcp"
            && manifest.as_ref().is_some_and(|p| {
                p.file_name().is_some_and(|n| n == "server.json")
                    && super::registry(&config(&package, p, 2 * 1024 * 1024).0)
            });
        facts.push(json!({"ecosystem":eco,"kind":c["kind"],"root":path_codec::encode(package.as_os_str()),"resolved_root":r,
            "manifest":manifest.as_ref().and_then(|p|rel(&root,p)),"resolved_manifest":manifest.as_ref().and_then(|p|canonical(p)),
            "manifest_key":key.map(|p|path_codec::encode(p.as_os_str())),"resolved_manifest_key":key.and_then(|p|canonical(p)),
            "entry_name":c["entry"]["name"],"wrapper":if eco=="codex"{manifest.as_ref().map(|p|wrapper(&package,p)).unwrap_or(json!("authored"))}else{json!("authored")},
            "registry":registry}));
    }
    let indexes = super::detect::dedupe(&json!({"candidates":facts,"portable_skills":portable}));
    Some(json!(indexes
        .as_array()?
        .iter()
        .map(|i| rows.get(i.as_u64()? as usize).cloned())
        .collect::<Option<Vec<_>>>()?))
}
