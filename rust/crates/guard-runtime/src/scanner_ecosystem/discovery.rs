use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
fn name(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or("")
}
fn parent(p: &str) -> &str {
    p.rsplit_once('/').map(|(a, _)| a).unwrap_or("")
}
fn join(p: &str, n: &str) -> String {
    if p.is_empty() {
        n.into()
    } else {
        format!("{p}/{n}")
    }
}
fn rows(v: &Value) -> impl Iterator<Item = &str> {
    v.as_array().into_iter().flatten().filter_map(Value::as_str)
}
pub(super) fn candidate(
    eco: &str,
    kind: &str,
    root: &str,
    manifest: Option<&str>,
    reason: &str,
) -> Value {
    json!({"ecosystem":eco,"kind":kind,"root":root,"manifest":manifest,"reason":reason,"entry":null,"entry_index":null,"marketplace_manifest":null,"source_entry":null,"config_layers":[]})
}
fn exists(d: &Value, p: &str) -> bool {
    d["exists"][p] == true
}
fn dependency(m: &Value) -> bool {
    [
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
    ]
    .iter()
    .any(|k| {
        m[*k].as_object().is_some_and(|o| {
            o.contains_key("@opencode/plugin") || o.contains_key("@opencode-ai/plugin")
        })
    })
}
fn opencode_root(p: &str) -> &str {
    let r = parent(p);
    if name(r) == ".opencode" {
        parent(r)
    } else {
        r
    }
}
fn package(d: &Value, r: &str) -> Option<String> {
    [join(r, "package.json"), join(r, ".opencode/package.json")]
        .into_iter()
        .find(|p| {
            let m = &d["manifests"][p];
            let gui = d["gui"][p] == true;
            if m.is_object() {
                dependency(m) || gui
            } else {
                gui && d["safe_regular"][p] == true
            }
        })
}
pub fn detect(d: &Value) -> Value {
    let files: Vec<_> = rows(&d["files"]).collect();
    let mut out = Vec::new();
    let selected = d["ecosystem"].as_str();
    let enabled = |id| selected.is_none() || selected == Some(id);
    if enabled("agent-plugins") {
        for &p in files.iter().filter(|p| name(p) == "plugin.json") {
            if ![
                ".codex-plugin",
                ".claude-plugin",
                ".cursor-plugin",
                ".kimi-plugin",
            ]
            .contains(&name(parent(p)))
                && super::agent_plugins::recognized(&d["manifests"][p])
            {
                out.push(candidate(
                    "agent-plugins",
                    "single-plugin",
                    parent(p),
                    Some(p),
                    "found Agent Plugins schema declaration in plugin.json",
                ));
            }
        }
    }
    if enabled("codex") {
        for &p in files
            .iter()
            .filter(|p| name(p) == "plugin.json" && name(parent(p)) == ".codex-plugin")
        {
            out.push(candidate(
                "codex",
                "single-plugin",
                parent(parent(p)),
                Some(p),
                "found .codex-plugin/plugin.json",
            ));
        }
        for &p in files.iter().filter(|p| name(p) == "marketplace.json") {
            let r = parent(p);
            let path = if name(r) == "plugins" && name(parent(r)) == ".agents" {
                Some(parent(parent(r)))
            } else if r.is_empty() || exists(d, &join(r, ".codex-plugin/plugin.json")) {
                Some(r)
            } else {
                None
            };
            if let Some(r) = path {
                out.push(candidate(
                    "codex",
                    "marketplace",
                    r,
                    Some(p),
                    "found Codex marketplace manifest",
                ));
            }
        }
    }

    if enabled("claude") {
        let mut standalone = Vec::new();
        let mut marketplaces = Vec::new();
        let mut listed = BTreeSet::new();
        for &p in files
            .iter()
            .filter(|p| name(p) == "plugin.json" && name(parent(p)) == ".claude-plugin")
        {
            standalone.push((
                p,
                candidate(
                    "claude",
                    "single-plugin",
                    parent(parent(p)),
                    Some(p),
                    "found .claude-plugin/plugin.json",
                ),
            ));
        }
        for &p in files
            .iter()
            .filter(|p| name(p) == "marketplace.json" && name(parent(p)) == ".claude-plugin")
        {
            let r = parent(parent(p));
            marketplaces.push(candidate(
                "claude",
                "marketplace",
                r,
                Some(p),
                "found .claude-plugin/marketplace.json",
            ));
            let manifest = &d["manifests"][p];
            let base = manifest["metadata"]["pluginRoot"]
                .as_str()
                .filter(|s| !s.is_empty())
                .and_then(|s| d["claude_paths"][r][s].as_str());
            for (index, entry) in manifest["plugins"]
                .as_array()
                .into_iter()
                .flatten()
                .enumerate()
            {
                if super::nonempty(&entry["name"]).is_none() {
                    continue;
                }
                let Some(source) = entry["source"].as_str().filter(|s| !s.is_empty()) else {
                    continue;
                };
                let sub = if source == "." || source.starts_with("./") {
                    d["claude_paths"][r][source].as_str()
                } else if !source.contains('/') {
                    base.and_then(|b| d["claude_paths"][b][source].as_str())
                } else {
                    None
                };
                let Some(sub) = sub else { continue };
                let own = join(sub, ".claude-plugin/plugin.json");
                if d["directory"][sub] != true
                    || d["symlink"][join(sub, ".claude-plugin")] == true
                    || d["symlink"][&own] == true
                    || (exists(d, &own) && d["safe_regular"][&own] != true)
                {
                    continue;
                }
                let manifest_path = if d["safe_regular"][&own] == true {
                    own.as_str()
                } else {
                    p
                };
                listed.insert(manifest_path.to_owned());
                let mut c = candidate(
                    "claude",
                    "single-plugin",
                    sub,
                    Some(manifest_path),
                    "local plugin declared in .claude-plugin/marketplace.json",
                );
                c["entry"] = entry.clone();
                c["entry_index"] = json!(index);
                c["marketplace_manifest"] = json!(p);
                marketplaces.push(c);
            }
        }
        out.extend(
            standalone
                .into_iter()
                .filter(|(p, _)| !listed.contains(*p))
                .map(|(_, c)| c),
        );
        out.extend(marketplaces);
    }
    if enabled("cursor") {
        let mut paths = Vec::new();
        let mut seen_dirs = BTreeSet::new();
        for dir in std::iter::once(".cursor-plugin").chain(rows(&d["cursor_dirs"])) {
            if !seen_dirs.insert(dir) {
                continue;
            }
            let r = parent(dir);
            paths.push(join(r, ".cursor-plugin/plugin.json"));
            let market = join(r, ".cursor-plugin/marketplace.json");
            if d["entry_exists"][&market] == true {
                out.push(candidate("cursor", "marketplace", r, Some(&market), ""));
                for e in d["manifests"][&market]["plugins"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .take(128)
                {
                    let Some(source) = e["source"].as_str() else {
                        continue;
                    };
                    let Some(child) = d["cursor_children"][r][source].as_str() else {
                        continue;
                    };
                    paths.push(child.to_owned());
                }
            }
        }
        let mut seen = BTreeSet::new();
        for p in paths {
            if seen.insert(p.clone()) && d["entry_exists"][&p] == true {
                out.push(candidate(
                    "cursor",
                    "single-plugin",
                    parent(parent(&p)),
                    Some(&p),
                    "",
                ));
            }
        }
    }
    if enabled("deepseek-harness") {
        for &p in files.iter().filter(|p| name(p) == "package.json") {
            if d["manifests"][p]["dsh"]["bundle"].is_object() {
                out.push(candidate(
                    "deepseek-harness",
                    "cordis-plugin",
                    parent(p),
                    Some(p),
                    "found package.json with dsh.bundle",
                ));
            }
        }
    }
    if enabled("gemini") {
        for &p in files.iter().filter(|p| name(p) == "gemini-extension.json") {
            out.push(candidate(
                "gemini",
                "extension",
                parent(p),
                Some(p),
                "found gemini-extension.json",
            ));
        }
    }
    if enabled("kimi") {
        let mut candidates = BTreeMap::new();
        for &p in files.iter().filter(|p| name(p) == "kimi.plugin.json") {
            candidates.insert(
                parent(p),
                candidate(
                    "kimi",
                    "plugin",
                    parent(p),
                    Some(p),
                    "found kimi.plugin.json",
                ),
            );
        }
        for p in rows(&d["kimi_dirs"]) {
            let m = join(p, "plugin.json");
            if !candidates.contains_key(parent(p)) && d["safe_regular"][&m] == true {
                candidates.insert(
                    parent(p),
                    candidate(
                        "kimi",
                        "plugin",
                        parent(p),
                        Some(&m),
                        "found .kimi-plugin/plugin.json",
                    ),
                );
            }
        }
        out.extend(candidates.into_values());
    }
    if enabled("opencode") {
        let mut order = Vec::new();
        let mut configs: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for n in ["opencode.json", "opencode.jsonc"] {
            for &p in files.iter().filter(|p| name(p) == n) {
                let root = opencode_root(p);
                if !configs.contains_key(root) {
                    order.push(root);
                }
                configs.entry(root).or_default().push(p);
            }
        }
        let mut roots = BTreeSet::new();
        for r in order {
            roots.insert(r);
            let mut layers = configs.remove(r).unwrap();
            layers.sort_by_key(|p| (parent(p) != r, name(p)));
            let last = layers.last().unwrap();
            let pkg = package(d, r);
            let mut c = candidate(
                "opencode",
                "workspace-bundle",
                r,
                pkg.as_deref().or(Some(last)),
                &format!("found {}", name(last)),
            );
            c["config_layers"] = json!(layers);
            out.push(c);
        }
        for p in rows(&d["opencode_dirs"]) {
            let r = parent(p);
            if roots.insert(r) {
                out.push(candidate(
                    "opencode",
                    "workspace-bundle",
                    r,
                    package(d, r).as_deref(),
                    "found .opencode workspace directory",
                ));
            }
        }
        for &p in files.iter().filter(|p| name(p) == "package.json") {
            let r = opencode_root(p);
            let m = &d["manifests"][p];
            if !roots.contains(r) && (dependency(m) || d["gui"][p] == true) {
                roots.insert(r);
                out.push(candidate(
                    "opencode",
                    "workspace-bundle",
                    r,
                    Some(p),
                    "found OpenCode plugin package.json",
                ));
            }
        }
    }
    if enabled("mcp") {
        let mut root_manifest = false;
        for &p in files
            .iter()
            .filter(|p| [".mcp.json", "mcp.json", "server.json"].contains(&name(p)))
        {
            let readable = d["mcp_readable"][p] == true;
            let looks = super::looks_mcp(&d["manifests"][p], name(p));
            if !looks && readable {
                continue;
            }
            root_manifest |= parent(p).is_empty();
            let reason = if looks {
                "found standalone MCP declaration"
            } else {
                "found MCP declaration with unreadable metadata"
            };
            out.push(candidate(
                "mcp",
                "mcp-server",
                parent(p),
                Some(p),
                &format!("{reason} {}", name(p)),
            ));
        }
        if !root_manifest {
            if let Some(&p) = files.iter().find(|&&p| {
                ["server.py", "main.py", "src/server.py", "src/main.py"].contains(&p)
                    && d["fastmcp"][p] == true
            }) {
                let mut c = candidate("mcp", "mcp-server", "", None, "found a FastMCP entry point");
                c["source_entry"] = json!(p);
                out.push(c);
            }
        }
    }
    if enabled("skill") {
        for &p in files.iter().filter(|p| name(p) == "SKILL.md") {
            out.push(candidate(
                "skill",
                "skill",
                parent(p),
                Some(p),
                "found standalone SKILL.md",
            ));
        }
    }
    json!(out)
}
