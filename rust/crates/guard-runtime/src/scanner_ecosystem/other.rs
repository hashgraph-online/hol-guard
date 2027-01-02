use super::{fields, metadata, names, nonempty, text};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
pub(crate) const CAPABILITIES: &[&str] = &[
    "tools",
    "tool",
    "tool_names",
    "toolNames",
    "allowed-tools",
    "resources",
    "resource",
    "resource_templates",
    "resourceTemplates",
    "prompts",
    "prompt",
    "tasks",
    "task",
    "hooks",
    "hook",
    "commands",
    "command",
    "entrypoint",
    "bin",
    "subprocesses",
    "processes",
    "exec",
    "execution",
    "runtime",
    "files",
    "paths",
    "file_access",
    "filesystem",
    "mounts",
    "env",
    "environment",
    "env_vars",
    "envVars",
    "environmentVariables",
    "url",
    "urls",
    "endpoint",
    "endpoints",
    "remotes",
    "servers",
    "scopes",
    "oauth_scopes",
    "oauthScopes",
    "account_scopes",
    "permissions",
    "sideEffects",
    "side_effects",
    "read",
    "reads",
    "write",
    "writes",
    "capabilities",
];
pub fn skill(d: &Value) -> Value {
    let m = &d["manifest"];
    let fields_map: Map<String, Value> = ["name", "description", "license"]
        .into_iter()
        .filter_map(|k| nonempty(&m[k]).map(|v| (k.into(), json!(v))))
        .collect();
    let mut raw = fields_map.clone();
    for k in CAPABILITIES {
        if let Some(v) = m.get(k) {
            raw.insert((*k).into(), v.clone());
        }
    }
    fields(
        nonempty(&m["name"]).or_else(|| text(&d["root_name"])),
        None,
        metadata(
            &Value::Object(fields_map.clone()),
            &["description", "license"],
        ),
        Map::from_iter([(
            "skills".into(),
            json!(text(&d["manifest_name"]).into_iter().collect::<Vec<_>>()),
        )]),
        &Value::Object(raw),
        json!([]),
    )
}
fn parse_fields(out: &mut Value, error: &Value) {
    out["manifest_parse_error"] = json!(!error.is_null());
    out["manifest_parse_error_reason"] = error.clone();
}
pub fn deepseek(d: &Value) -> Value {
    let m = &d["manifest"];
    let dsh = &m["dsh"];
    let mut c = Map::new();
    let patch = &dsh["bundle"]["patch"];
    let one = [patch.clone()];
    let entries = patch.as_array().map(Vec::as_slice).unwrap_or(&one);
    let patches: Option<Vec<_>> = entries
        .iter()
        .map(|v| nonempty(v).filter(|p| !p.contains('\0')))
        .collect();
    if let Some(p) = patches.filter(|x| !x.is_empty()) {
        c.insert("bundle_patches".into(), json!(p));
    }
    if let Some(v) = nonempty(&dsh["client"]) {
        c.insert("clients".into(), json!([v]));
    }
    let mut out = fields(
        text(&m["name"]),
        text(&m["version"]),
        metadata(m, &["description", "license", "homepage"]),
        c,
        m,
        json!([]),
    );
    parse_fields(&mut out, &d["parse_error_reason"]);
    out
}
pub(super) fn path_values(v: &Value) -> Vec<&str> {
    if let Some(s) = text(v) {
        vec![s]
    } else {
        v.as_array()
            .map(|a| a.iter().filter_map(text).collect())
            .unwrap_or_default()
    }
}
fn declared(d: &Value, v: &Value, pattern: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for raw in path_values(v) {
        if let Some(items) = d["files_by_pattern"][pattern][raw].as_array() {
            out.extend(items.iter().filter_map(text).map(str::to_owned));
        }
    }
    out
}
pub fn kimi(d: &Value) -> Value {
    let m = &d["manifest"];
    let mut c = Map::new();
    let default_skill = json!("./SKILL.md");
    let default_agents = json!("./agents/");
    for (component, field, pattern) in [
        ("skills", "skills", "*"),
        ("agents", "agents", "*.md"),
        ("commands", "commands", "*.md"),
        ("system_prompt", "systemPromptPath", "*"),
    ] {
        let mut v = &m[field];
        if v.is_null() && field == "skills" && d["default_skill_exists"] == true {
            v = &default_skill
        }
        if v.is_null() && field == "agents" && d["default_agents_exists"] == true {
            v = &default_agents
        }
        let files = declared(d, v, pattern);
        if !files.is_empty() {
            c.insert(component.into(), json!(files));
        }
    }
    if let Some(servers) = m["mcpServers"].as_object() {
        c.insert("mcp_servers".into(), json!(names(&m["mcpServers"])));
        let mut files = BTreeSet::new();
        for server in servers.values() {
            if text(&server["command"]).is_some_and(|v| v.starts_with("./")) {
                files.extend(declared(d, &server["command"], "*"));
            }
            if let Some(args) = server["args"].as_array() {
                for arg in args {
                    if text(arg).is_some_and(|v| v.starts_with("./")) {
                        files.extend(declared(d, arg, "*"));
                    }
                }
            }
        }
        if !files.is_empty() {
            c.insert("mcp_files".into(), json!(files));
        }
    }
    let mut out = fields(
        text(&m["name"]),
        text(&m["version"]),
        metadata(m, &["description", "homepage", "license"]),
        c,
        m,
        json!([]),
    );
    parse_fields(&mut out, &d["parse_error_reason"]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn manifest_paths_are_a_variadic_collection() {
        assert!(path_values(&Value::Null).is_empty());
        assert_eq!(path_values(&json!("one")), vec!["one"]);
        assert_eq!(
            path_values(&json!(["one", "two", 3, "three"])),
            vec!["one", "two", "three"]
        );
    }
}
