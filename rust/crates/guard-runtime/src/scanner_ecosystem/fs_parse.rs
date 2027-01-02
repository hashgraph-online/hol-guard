//! Native normalization against an already-authorized package root.
use super::{
    fs_discovery::{config, path_exists, py_value, rel},
    manifest_parse, pyjson, secure_io, walk,
};
use serde_json::{json, Map, Value};
use std::{
    fs,
    path::{Component, Path, PathBuf},
};
pub(crate) fn root_relative(root: &Path, raw: &str) -> Option<PathBuf> {
    if raw.contains('\0') {
        return None;
    }
    let os = super::path_codec::decode(raw)?;
    let path = Path::new(&os);
    if path.is_absolute() {
        return None;
    }
    let candidate = root.join(path);
    // Python resolve(strict=False) follows the existing part; handle absent
    // leaf or glob without treating lexical parent escapes as authority.
    let mut prefix = candidate.as_path();
    let mut tail = Vec::new();
    let mut resolved = loop {
        match fs::canonicalize(prefix) {
            Ok(p) => break p,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
        tail.push(prefix.file_name()?.to_os_string());
        prefix = prefix.parent()?;
    };
    for part in tail.into_iter().rev() {
        if part == ".." {
            resolved.pop();
        } else if part != "." {
            resolved.push(part)
        }
    }
    if !resolved.starts_with(root) {
        return None;
    }
    Some(candidate)
}
fn files_for(root: &Path, reference: &str, pattern: &str) -> Option<Vec<String>> {
    if !reference.starts_with("./") {
        return Some(vec![]);
    }
    let Some(path) = root_relative(root, reference) else {
        return Some(vec![]);
    };
    if path.is_symlink() {
        return Some(vec![]);
    }
    if path.is_file() {
        if pattern == "*"
            || pattern == "*.md"
                && path
                    .file_name()
                    .is_some_and(|name| super::path_codec::encode(name).ends_with(".md"))
        {
            return Some(vec![rel(root, &path)?]);
        }
        return Some(vec![]);
    }
    walk::walk(root, &path, pattern, false)
        .iter()
        .map(|p| rel(root, p))
        .collect()
}
pub(crate) fn raw_manifest(
    root: &Path,
    p: &Path,
    limit: usize,
) -> Result<(Value, String), &'static str> {
    let bytes = secure_io::read(root, p, limit).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => "file-not-found",
        std::io::ErrorKind::PermissionDenied => "permission-denied",
        _ => "read-error",
    })?;
    let text = String::from_utf8(bytes).map_err(|_| "invalid-encoding")?;
    let value = pyjson::parse_escaping_lone_surrogates(&text).map_err(|_| "invalid-json")?;
    if !matches!(value, pyjson::PyVal::Dict(_)) {
        return Err("not-object");
    }
    let mut raw = String::new();
    manifest_parse::serialize(&value, &mut raw);
    Ok((py_value(&value), raw))
}
pub(crate) fn manifest_path(root: &Path, relative: &Value) -> Option<PathBuf> {
    let r = super::path_codec::decode(relative.as_str()?)?;
    let p = Path::new(&r);
    if p.is_absolute()
        || p.components()
            .any(|c| matches!(c, Component::ParentDir | Component::Prefix(_)))
    {
        return None;
    }
    Some(root.join(p))
}
pub fn run(d: &Value) -> Option<Value> {
    let root = match fs::canonicalize(super::path_codec::decode(d["root"].as_str()?)?) {
        Ok(path) => path,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Some(json!({"required_evidence_unavailable":"package-root-missing"}));
        }
        Err(_) => return None,
    };
    let eco = d["ecosystem"].as_str()?;
    if eco == "opencode" {
        return super::fs_opencode::run(&root, d);
    }
    if eco == "skill" {
        return super::fs_skill::standalone(&root, d);
    }
    let kind = d["kind"].as_str()?;
    let path = manifest_path(&root, &d["manifest"]);
    let main_limit = match eco {
        "mcp" => 2 * 1024 * 1024,
        "cursor" | "agent-plugins" => 1024 * 1024,
        _ => 32 * 1024 * 1024,
    };
    let result = path
        .as_ref()
        .map(|p| {
            if eco == "cursor"
                && super::fs_discovery::local(
                    &root,
                    &root,
                    &rel(&root, p).unwrap_or_default(),
                    false,
                )
                .is_none()
            {
                return Err("unsafe-manifest-path");
            }
            if fs::symlink_metadata(p).is_ok_and(|meta| meta.len() > main_limit as u64) {
                return Err("manifest-too-large");
            }
            raw_manifest(&root, p, main_limit)
        })
        .unwrap_or(Err("file-not-found"));
    let (m, raw, error) = match result {
        Ok((m, r)) => (m, r, Value::Null),
        Err(e) => (json!({}), "{}".into(), json!(e)),
    };
    let mut fact = json!({"manifest":m,"single":kind=="single-plugin","parse_error_reason":error,"root_name":root.file_name().map(super::path_codec::encode).unwrap_or_default(),"manifest_name":path.as_ref().and_then(|p|p.file_name()).map(super::path_codec::encode)});
    let result = match eco {
        "codex" => {
            fact["default_skills_exists"] = json!(path_exists(&root.join("skills")));
            fact["declared_safe"] = json!(fact["manifest"]["skills"]
                .as_str()
                .and_then(|r| root_relative(&root, r))
                .is_some());
            super::codex(&fact)
        }
        "gemini" => {
            let commands = root.join("commands");
            let hooks = root.join("hooks/hooks.json");
            fact["commands_dir"] = json!(commands.is_dir());
            fact["command_paths"] = json!(walk::walk(&root, &commands, "*.toml", false)
                .iter()
                .map(|p| rel(&root, p))
                .collect::<Option<Vec<_>>>()?);
            fact["hooks_parent_symlink"] = json!(root.join("hooks").is_symlink());
            fact["hooks_present"] = json!(path_exists(&hooks));
            fact["hooks"] = config(&root, &hooks, 1024 * 1024).0;
            super::gemini(&fact)
        }
        "deepseek-harness" => {
            // A detected manifest may change before normalization. Preserve
            // the explicit error-bearing package rather than losing it.
            if !error.is_null() {
                fact["parse_error_reason"] = json!(match (path.as_ref(), error.as_str()) {
                    (None, _) => "missing manifest",
                    (_, Some("not-object")) => "package.json must contain a JSON object",
                    (_, Some("invalid-json")) => "package.json contains invalid JSON",
                    (_, Some("invalid-encoding")) => "package.json is not valid UTF-8",
                    (_, Some("permission-denied")) => "package.json permission denied",
                    (_, Some("file-not-found")) => "package.json not found",
                    _ => "package.json read failed",
                });
            }
            super::other::deepseek(&fact)
        }
        "kimi" => {
            let mut refs = std::collections::BTreeMap::<&str, Vec<&str>>::new();
            for (field, pattern) in [
                ("skills", "*"),
                ("agents", "*.md"),
                ("commands", "*.md"),
                ("systemPromptPath", "*"),
            ] {
                let mut values = super::other::path_values(&m[field]);
                if values.is_empty() && m[field].is_null() {
                    if field == "skills" {
                        values.push("./SKILL.md");
                    }
                    if field == "agents" {
                        values.push("./agents/");
                    }
                }
                refs.entry(pattern).or_default().extend(values);
            }
            for server in m["mcpServers"]
                .as_object()
                .into_iter()
                .flat_map(|m| m.values())
            {
                let values = refs.entry("*").or_default();
                if let Some(command) = server["command"].as_str() {
                    values.push(command);
                }
                if let Some(args) = server["args"].as_array() {
                    values.extend(args.iter().filter_map(Value::as_str));
                }
            }
            let mut patterns = Map::new();
            for (pattern, values) in refs {
                let mut observed = Map::new();
                let mut cache = std::collections::BTreeMap::<PathBuf, Value>::new();
                for r in values.into_iter().filter(|r| r.starts_with("./")) {
                    if observed.contains_key(r) {
                        continue;
                    }
                    let Some(path) = root_relative(&root, r) else {
                        continue;
                    };
                    let paths = if let Some(paths) = cache.get(&path) {
                        paths.clone()
                    } else {
                        let paths = json!(files_for(&root, r, pattern)?);
                        cache.insert(path, paths.clone());
                        paths
                    };
                    observed.insert(r.into(), paths);
                }
                patterns.insert(pattern.into(), Value::Object(observed));
            }
            fact["files_by_pattern"] = Value::Object(patterns);
            fact["default_skill_exists"] = json!(root.join("SKILL.md").is_file());
            fact["default_agents_exists"] = json!(root.join("agents").is_dir());
            super::other::kimi(&fact)
        }
        "agent-plugins" => super::fs_skill::agent(&root, &m, &raw)?,
        "cursor" => super::fs_hosts::cursor(&root, d, &m, !error.is_null(), &raw)?,
        "claude" => super::fs_hosts::claude(&root, d, &m, &raw)?,
        "mcp" => {
            if let Some(entry) = d["source_entry"].as_str() {
                fact["source_entry"] = json!(entry)
            }
            super::mcp(&fact)
        }
        _ => return None,
    };
    // Output raw manifest as a lossless string so the existing model decoder
    // preserves key order, nonfinite values and genuine surrogate spellings.
    let mut result = result;
    if eco == "codex" {
        // Bind wrapper classification to the very same manifest observation.
        // The host never sends the entire manifest back through a request frame.
        result["native_wrapper_kind"] = super::fs_dedupe::wrapper_kind(&root, &m);
    }
    if eco != "claude" {
        result["raw_manifest_json"] = json!(raw);
    }
    if error == "manifest-too-large" {
        result["manifest_parse_error"] = json!(true);
        result["manifest_parse_error_reason"] = error;
    }
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn kimi_surrogate_filename_and_unrelated_metadata_leave_components_intact() {
        use std::os::unix::ffi::OsStringExt;
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        let filename = std::ffi::OsString::from_vec(b"agent-\xff.md".to_vec());
        fs::write(root.join(&filename), "# fixture").unwrap();
        fs::write(
            root.join("kimi.plugin.json"),
            r#"{"name":"fixture","agents":"./agent-\udcff.md","extra":["./","././"]}"#,
        )
        .unwrap();
        let result=run(&json!({"root":super::super::path_codec::encode(root.as_os_str()),"manifest":"kimi.plugin.json","ecosystem":"kimi","kind":"plugin"})).unwrap();
        assert_eq!(result["name"], "fixture");
        assert_eq!(
            result["components"]["agents"],
            json!([super::super::path_codec::encode(&filename)])
        );
    }
    #[test]
    fn changed_deepseek_manifest_keeps_error_bearing_package() {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        let path = root.join("package.json");
        fs::write(&path, "[]").unwrap();
        let result = run(&json!({"root":super::super::path_codec::encode(root.as_os_str()),"manifest":"package.json","ecosystem":"deepseek-harness","kind":"cordis-plugin"})).unwrap();
        assert_eq!(result["manifest_parse_error"], true);
        assert_eq!(
            result["manifest_parse_error_reason"],
            "package.json must contain a JSON object"
        );
    }
    #[cfg(unix)]
    #[test]
    fn linked_cursor_manifest_is_unchecked() {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        fs::create_dir(root.join("linked")).unwrap();
        fs::write(root.join("linked/plugin.json"), r#"{"name":"sample"}"#).unwrap();
        std::os::unix::fs::symlink(root.join("linked"), root.join(".cursor-plugin")).unwrap();
        let result=run(&json!({"root":super::super::path_codec::encode(root.as_os_str()),"manifest":".cursor-plugin/plugin.json","ecosystem":"cursor","kind":"single-plugin"})).unwrap();
        assert_eq!(result["manifest_parse_error"], true);
    }
}
