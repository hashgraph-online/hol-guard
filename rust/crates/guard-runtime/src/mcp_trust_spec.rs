//! Exact shared scanner/AIBOM MCP rubric, embedded at compile time.
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

const RAW: &str = include_str!(
    "../../../../src/codex_plugin_scanner/guard/contracts/data/trust/mcp-baseline.v1.json"
);

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Spec {
    pub spec_id: String,
    pub version: String,
    pub label: String,
    pub spec_path: String,
    pub derived_from: Vec<String>,
    pub profile_id: String,
    pub profile_version: String,
    pub adapters: Vec<Adapter>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Adapter {
    pub adapter_id: String,
    pub label: String,
    pub weight: f64,
    pub component_keys: Vec<String>,
    pub contribution_mode: Mode,
    pub default_component_key: String,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Mode {
    Conditional,
    Universal,
    Scoped,
}

pub(crate) fn mcp_baseline() -> &'static Spec {
    static SPEC: OnceLock<Spec> = OnceLock::new();
    SPEC.get_or_init(|| serde_json::from_str(RAW).expect("compiled MCP trust spec"))
}
