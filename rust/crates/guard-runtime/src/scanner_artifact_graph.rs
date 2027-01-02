use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const NODE_LIMIT: usize = 512;
const EDGE_LIMIT: usize = 1024;
const TEXT_LIMIT: usize = 180;
const ID_LIMIT: usize = 1024 * 1024;
const INVALID: &str = "artifact_graph_identity_invalid";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Input {
    pub artifact_kind: String,
    pub packages: Vec<Package>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Package {
    ecosystem: String,
    package_kind: String,
    manifest_relative: Option<String>,
    root_relative: Option<String>,
    marketplace_declared: bool,
    marketplace_relative: Option<String>,
    name: Option<String>,
    version: Option<String>,
    marketplace_entry_name: Option<String>,
    components: Vec<String>,
    declared_capabilities: Vec<String>,
    dependencies: Vec<Dependency>,
    dependencies_incomplete: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Dependency {
    ecosystem: String,
    scopes: Vec<String>,
}

fn public_text(text: &str) -> bool {
    let mut chars = text.chars();
    let first = chars.next();
    let drive_path = first.is_some_and(|c| c.is_ascii_alphabetic())
        && chars.next() == Some(':')
        && matches!(chars.next(), Some('/' | '\\'));
    !text.is_empty()
        && text.chars().count() <= TEXT_LIMIT
        && !text.chars().any(|c| u32::from(c) < 32)
        && !matches!(first, Some('~' | '/' | '\\'))
        && !drive_path
        && !["../", "..\\", "./", ".\\"]
            .iter()
            .any(|prefix| text.starts_with(prefix))
        && !text.contains("/private/")
        && !text.contains("\\private\\")
}

fn private_capability_kind(kind: &str) -> bool {
    // These are the only non-ASCII case folds that occur in the three
    // blocked ASCII labels, derived from Python's Unicode casefold table.
    let folded = kind
        .to_ascii_lowercase()
        .replace('ſ', "s")
        .replace('ﬁ', "fi");
    matches!(folded.as_str(), "file_paths" | "prompt" | "prompts")
}

fn package_relative_component(text: &str) -> bool {
    static RESERVED: OnceLock<Regex> = OnceLock::new();
    if text == "./" {
        return true;
    }
    if text.is_empty()
        || !text
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'/' | b'-'))
    {
        return false;
    }
    let reserved = RESERVED.get_or_init(|| {
        Regex::new(r"(?i)(?:gh[pous]_|sk-)[\w-]{8,}|\b(?:gh[pous]_|sk-)")
            .expect("static package component expression")
    });
    if reserved.is_match(text) {
        return false;
    }
    let path = text.strip_prefix("./").unwrap_or(text);
    let path = path.strip_suffix('/').unwrap_or(path);
    path.split('/').all(|part| {
        !matches!(
            part.to_ascii_lowercase().as_str(),
            "" | "." | ".." | "private"
        )
    })
}

pub(crate) fn public_capabilities(capabilities: &[String], snapshot: bool) -> Vec<&str> {
    let mut public = BTreeSet::new();
    for capability in capabilities {
        if !public_text(capability) {
            continue;
        }
        let (kind, mut operand) = capability.split_once(':').unwrap_or((capability, ""));
        if private_capability_kind(kind) {
            continue;
        }
        if kind == "component" {
            operand = operand.split_once(':').map_or("", |(_, value)| value);
            if snapshot && operand.contains('/') && package_relative_component(operand) {
                public.insert(capability.as_str());
                continue;
            }
            if operand.contains(['/', '\\']) {
                continue;
            }
        }
        if !operand.starts_with("<user>") && (operand.is_empty() || public_text(operand)) {
            public.insert(capability.as_str());
        }
    }
    public.into_iter().collect()
}

fn relative(value: Option<&str>) -> Option<&str> {
    let value = value?;
    (!value.is_empty()
        && !value.starts_with('/')
        && !value.split('/').any(|component| component == ".."))
    .then_some(value)
}

fn id(prefix: &str, value: Value) -> Result<String, &'static str> {
    let mut bytes = Vec::new();
    guard_contracts::write_canonical_json_with_limit(&value, &mut bytes, ID_LIMIT, INVALID)?;
    Ok(format!("{prefix}-{:x}", Sha256::digest(&bytes)))
}

fn package_id(package: &Package) -> Result<Option<String>, &'static str> {
    let Some(path) = relative(package.manifest_relative.as_deref()) else {
        return Ok(None);
    };
    let mut identity = vec![
        package.ecosystem.as_str(),
        package.package_kind.as_str(),
        path,
    ];
    if package.ecosystem == "claude"
        && package.package_kind == "single-plugin"
        && path.rsplit('/').next() == Some("marketplace.json")
    {
        let Some(root) = relative(package.root_relative.as_deref()) else {
            return Ok(None);
        };
        identity.extend([root, package.name.as_deref().unwrap_or("")]);
    } else if package.marketplace_declared {
        let Some(marketplace) = relative(package.marketplace_relative.as_deref()) else {
            return Ok(None);
        };
        identity.extend([
            marketplace,
            package.marketplace_entry_name.as_deref().unwrap_or(""),
        ]);
    }
    id("package", json!(identity)).map(Some)
}

struct Graph {
    nodes: Vec<Value>,
    indices: BTreeMap<String, usize>,
    edges: Vec<Value>,
    truncated: bool,
    prior_edges: usize,
}

impl Graph {
    fn with_root(kind: &str) -> Self {
        Self {
            nodes: vec![json!({"id": "root", "kind": "artifact", "artifactKind": kind})],
            indices: BTreeMap::from([("root".to_owned(), 0)]),
            edges: Vec::new(),
            truncated: false,
            prior_edges: 0,
        }
    }

    fn append(
        &mut self,
        parent: &str,
        kind: &str,
        id: &str,
        scope: Option<&str>,
        node: Value,
    ) -> bool {
        if self.prior_edges + self.edges.len() >= EDGE_LIMIT
            || (!self.indices.contains_key(id) && self.indices.len() >= NODE_LIMIT)
        {
            self.truncated = true;
            return false;
        }
        self.indices.entry(id.to_owned()).or_insert_with(|| {
            let current = self.nodes.len();
            self.nodes.push(node);
            current
        });
        let mut edge = json!({"from": parent, "to": id, "type": kind});
        if let Some(scope) = scope {
            edge["scope"] = json!(scope);
        }
        self.edges.push(edge);
        true
    }

    fn finish(self) -> Value {
        json!({
            "schemaVersion": "artifact-graph.v1",
            "nodes": self.nodes,
            "edges": self.edges,
            "truncated": self.truncated
        })
    }
}

fn package_node(package_id: &str, package: &Package) -> Value {
    let mut node = json!({
        "id": package_id,
        "kind": "package",
        "ecosystem": package.ecosystem,
        "packageKind": package.package_kind
    });
    for (key, value) in [
        ("name", package.name.as_deref()),
        (
            "marketplaceEntryName",
            package.marketplace_entry_name.as_deref(),
        ),
        ("version", package.version.as_deref()),
    ] {
        if let Some(text) = value.filter(|text| public_text(text)) {
            node[key] = json!(text);
        }
    }
    if !package.components.is_empty() {
        node["components"] = json!(package.components.iter().collect::<BTreeSet<_>>());
    }
    let capabilities = public_capabilities(&package.declared_capabilities, false);
    if !capabilities.is_empty() {
        node["declaredCapabilities"] = json!(capabilities);
    }
    node
}

fn add_surfaces(graph: &mut Graph, key: &str, package: &Package) -> Result<(), &'static str> {
    for component in package.components.iter().collect::<BTreeSet<_>>() {
        let surface = id("surface", json!([key, component]))?;
        if !graph.append(
            key,
            "exposes",
            &surface,
            None,
            json!({"id": surface, "kind": "surface", "surfaceType": component}),
        ) {
            break;
        }
    }
    for capability in public_capabilities(&package.declared_capabilities, false) {
        let capability_id = id("capability", json!(capability))?;
        if !graph.append(
            key,
            "declares",
            &capability_id,
            None,
            json!({"id": capability_id, "kind": "capability", "value": capability}),
        ) {
            break;
        }
    }
    Ok(())
}
fn add_dependencies(graph: &mut Graph, key: &str, package: &Package) -> Result<(), &'static str> {
    for (index, dependency) in package.dependencies.iter().enumerate() {
        let dependency_id = id("dependency", json!([key, index]))?;
        for scope in &dependency.scopes {
            if !graph.append(key, "declaresDependency", &dependency_id, Some(scope),
                    json!({"id": dependency_id, "kind": "dependency", "dependencyEcosystem": dependency.ecosystem})) {
                    break;
                }
        }
    }
    Ok(())
}

pub(crate) fn project(input: Input) -> Result<Value, &'static str> {
    let mut graph = Graph::with_root(&input.artifact_kind);
    let mut packages = BTreeMap::new();
    for package in &input.packages {
        graph.truncated |= package.dependencies_incomplete;
        if let Some(identity) = package_id(package)? {
            packages.entry(identity).or_insert(package);
        } else {
            graph.truncated = true;
        }
    }
    for (key, package) in &packages {
        if !graph.append("root", "contains", key, None, package_node(key, package)) {
            break;
        }
    }
    for (key, package) in &packages {
        if !graph.indices.contains_key(key) {
            break;
        }
        add_surfaces(&mut graph, key, package)?;
    }
    for (key, package) in &packages {
        if !graph.indices.contains_key(key) {
            break;
        }
        add_dependencies(&mut graph, key, package)?;
    }
    Ok(graph.finish())
}

pub(crate) const COMMAND: &str = "scanner-artifact-graph";
pub(crate) const FEATURE: &str = "native-scanner-artifact-graph-v1";
#[path = "scanner_artifact_graph_batch.rs"]
mod batch;
pub(crate) use batch::FEATURE as BATCH_FEATURE;
const SCHEMA: &str = "guard.scanner-artifact-graph.v1";
const WIRE_LIMIT: usize = 1024 * 1024;

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Report {
        schema: String,
        input: Input,
        snapshot_labels: Vec<String>,
    },
    Select {
        schema: String,
        state: Option<batch::Selection>,
        packages: Vec<batch::IndexedPackage>,
    },
    Phase {
        schema: String,
        phase: batch::Phase,
        state: batch::State,
        packages: Vec<batch::SelectedPackage>,
    },
    Filter {
        schema: String,
        groups: Vec<Vec<String>>,
        snapshot: bool,
    },
}

pub(crate) fn run(bytes: &[u8]) -> Result<Value, String> {
    if bytes.len() > WIRE_LIMIT {
        return Ok(json!({"schema": SCHEMA, "result": "input_limit"}));
    }
    let request: Request =
        serde_json::from_slice(bytes).map_err(|_| "artifact_graph_request_invalid".to_owned())?;
    let result = match request {
        Request::Report {
            schema,
            input,
            snapshot_labels,
        } if schema == SCHEMA => {
            let graph = project(input).map_err(str::to_owned)?;
            json!({
                "schema": SCHEMA, "result": "report", "graph": graph,
                "snapshot_labels": public_capabilities(&snapshot_labels, true)
            })
        }
        Request::Filter {
            schema,
            groups,
            snapshot,
        } if schema == SCHEMA && groups.len() <= 2 => {
            let labels: Vec<_> = groups
                .iter()
                .map(|group| public_capabilities(group, snapshot))
                .collect();
            json!({"schema": SCHEMA, "result": "filter", "groups": labels})
        }
        Request::Select {
            schema,
            state,
            packages,
        } if schema == SCHEMA => batch::select(state, packages, bytes)?,
        Request::Phase {
            schema,
            phase,
            state,
            packages,
        } if schema == SCHEMA => batch::phase(phase, state, packages, bytes)?,
        _ => return Err("artifact_graph_request_invalid".to_owned()),
    };
    if serde_json::to_vec(&result)
        .map_err(|_| "artifact_graph_response_invalid".to_owned())?
        .len()
        > if matches!(result["result"].as_str(), Some("select" | "phase")) {
            2 * WIRE_LIMIT
        } else {
            WIRE_LIMIT
        }
    {
        return Ok(json!({"schema": SCHEMA, "result": "output_limit"}));
    }
    Ok(result)
}

#[cfg(test)]
#[path = "scanner_artifact_graph_tests.rs"]
mod tests;
