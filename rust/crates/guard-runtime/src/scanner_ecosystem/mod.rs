use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
mod claude;
mod cursor;
mod detect;
mod discovery;
mod fs_dedupe;
mod fs_discovery;
mod fs_parse;
mod large_package;
mod opencode;
mod production_wire;
pub(crate) use production_wire::{answer, COMMAND, FEATURE};
mod fs_hosts;
mod fs_opencode;
mod fs_skill;
mod path_codec;
mod walk;
mod wrapper;
use crate::pyjson;
mod raw_value;
use crate::hermes_yaml;
mod manifest_parse;
mod skill_yaml;
mod secure_io {
    pub(super) use guard_secure_fs::read_scanner_within_root as read;
}
mod agent_plugins;
mod other;
fn text(v: &Value) -> Option<&str> {
    v.as_str()
}
fn nonempty(v: &Value) -> Option<&str> {
    text(v).filter(|s| {
        !s.trim_matches(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c))
            .is_empty()
    })
}
fn metadata(m: &Value, keys: &[&str]) -> Map<String, Value> {
    keys.iter()
        .filter_map(|k| text(&m[*k]).map(|v| ((*k).into(), json!(v))))
        .collect()
}
fn fields(
    name: Option<&str>,
    version: Option<&str>,
    meta: Map<String, Value>,
    components: Map<String, Value>,
    manifest: &Value,
    component_manifests: Value,
) -> Value {
    json!({"name":name,"version":version,"metadata":meta,"components":components,"raw_manifest":manifest,"component_manifests":component_manifests})
}
fn codex(d: &Value) -> Value {
    let m = &d["manifest"];
    let mut skills = nonempty(&m["skills"]);
    if d["single"] == true {
        let ignored = skills.is_none_or(|v| {
            v.strip_prefix("./").is_none_or(|r| {
                r.is_empty() || r.starts_with(['/', '\\']) || r.split('/').any(|p| p == "..")
            })
        });
        if ignored {
            if d["default_skills_exists"] == true {
                skills = Some("./skills")
            } else if skills.is_none() || d["declared_safe"] == true {
                skills = None
            }
        }
        skills = skills.or_else(|| nonempty(&m["skills"]));
    }
    let c = skills
        .map(|x| Map::from_iter([("skills".into(), json!([x]))]))
        .unwrap_or_default();
    fields(
        text(&m["name"]),
        text(&m["version"]),
        metadata(m, &["description", "license", "homepage", "repository"]),
        c,
        m,
        json!([]),
    )
}
const EVENTS: &[&str] = &[
    "AfterAgent",
    "AfterModel",
    "AfterTool",
    "BeforeAgent",
    "BeforeModel",
    "BeforeTool",
    "BeforeToolSelection",
    "Notification",
    "PreCompress",
    "SessionEnd",
    "SessionStart",
];
fn gemini_events(config: &Value) -> (Vec<String>, bool) {
    let Some(hooks) = config["hooks"].as_object() else {
        return (vec![], false);
    };
    let mut events = BTreeSet::new();
    let mut complete = true;
    for (event, groups) in hooks {
        let Some(groups) = groups
            .as_array()
            .filter(|_| EVENTS.contains(&event.as_str()))
        else {
            complete = false;
            continue;
        };
        for group in groups {
            let Some(commands) = group["hooks"].as_array() else {
                complete = false;
                continue;
            };
            if group.get("matcher").is_some_and(|v| !v.is_string())
                || group.get("sequential").is_some_and(|v| !v.is_boolean())
            {
                complete = false
            }
            for hook in commands {
                if hook["type"] != "command" || nonempty(&hook["command"]).is_none() {
                    complete = false;
                    continue;
                }
                events.insert(event.clone());
            }
        }
    }
    (events.into_iter().collect(), complete)
}
fn names(v: &Value) -> Vec<String> {
    v.as_object()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default()
}
fn gemini(d: &Value) -> Value {
    let m = &d["manifest"];
    let mut c = Map::new();
    let mut meta = metadata(m, &["description", "publisher"]);
    if d["commands_dir"] == true {
        c.insert("commands".into(), d["command_paths"].clone());
    }
    if m["mcpServers"].is_object() {
        c.insert("mcp_servers".into(), json!(names(&m["mcpServers"])));
    }
    if let Some(v) = nonempty(&m["contextFileName"]) {
        c.insert("context_files".into(), json!([v]));
    }
    let mut events = vec![];
    if d["hooks_parent_symlink"] == true {
        meta.insert("hooks_incomplete".into(), json!("true"));
    } else if d["hooks_present"] == true {
        c.insert("hooks".into(), json!(["hooks/hooks.json"]));
        let (e, ok) = gemini_events(&d["hooks"]);
        events = e;
        if !ok {
            meta.insert("hooks_incomplete".into(), json!("true"));
        }
    }
    fields(
        text(&m["name"]),
        text(&m["version"]),
        meta,
        c,
        m,
        if events.is_empty() {
            json!([])
        } else {
            json!([{"hooks":events}])
        },
    )
}
fn registry_name(m: &Value) -> Option<&str> {
    let n = text(&m["name"])?;
    let (a, b) = n.split_once('/')?;
    (n.len() <= 200
        && !a.is_empty()
        && !b.is_empty()
        && a.bytes()
            .all(|x| x.is_ascii_alphanumeric() || matches!(x, b'.' | b'-'))
        && b.bytes()
            .all(|x| x.is_ascii_alphanumeric() || matches!(x, b'.' | b'_' | b'-')))
    .then_some(n)
}
fn registry(m: &Value) -> bool {
    let schema = text(&m["$schema"])
        .and_then(|s| s.strip_prefix("https://static.modelcontextprotocol.io/schemas/"))
        .and_then(|s| s.strip_suffix("/server.schema.json"))
        .is_some_and(|v| {
            v.len() == 10
                && v.bytes().enumerate().all(|(i, b)| {
                    if i == 4 || i == 7 {
                        b == b'-'
                    } else {
                        b.is_ascii_digit()
                    }
                })
        });
    schema
        || (registry_name(m).is_some()
            && m["version"].is_string()
            && (m["remotes"].is_array() || m["packages"].is_array()))
}
fn looks_mcp(m: &Value, n: &str) -> bool {
    m.is_object()
        && (m["mcpServers"].is_object()
            || m["servers"].is_object()
            || (n == "server.json"
                && (registry(m)
                    || ((m["transport"].is_string() || m["transport"].is_object())
                        && ["command", "url", "endpoint"]
                            .iter()
                            .any(|k| m[*k].is_string())))))
}
fn mcp(d: &Value) -> Value {
    if let Some(e) = text(&d["source_entry"]) {
        return fields(
            None,
            None,
            Map::new(),
            Map::from_iter([("mcp_source".into(), json!([e]))]),
            &json!({}),
            json!([]),
        );
    }
    let m = &d["manifest"];
    let file = text(&d["manifest_name"]);
    let reg = file == Some("server.json") && registry(m);
    let name = reg.then(|| registry_name(m)).flatten();
    let version = reg
        .then(|| text(&m["version"]).filter(|s| pyjson::escaped_code_points(s).count() <= 128))
        .flatten();
    let servers = if m["mcpServers"].is_object() {
        &m["mcpServers"]
    } else {
        &m["servers"]
    };
    let ns = name
        .map(|n| vec![n.to_owned()])
        .unwrap_or_else(|| names(servers));
    fields(
        name.or_else(|| text(&d["root_name"])),
        version,
        Map::new(),
        Map::from_iter([
            ("mcp_servers".into(), json!(ns)),
            (
                "mcp_files".into(),
                json!(file.into_iter().collect::<Vec<_>>()),
            ),
        ]),
        m,
        json!([]),
    )
}
