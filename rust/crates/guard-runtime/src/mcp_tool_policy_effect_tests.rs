//! The effect class a remote MCP call carries in the decision payload (GSB-T105).

use guard_contracts::{
    BrowserMcpArtifactV1, LocalMcpServerMaterialV1, McpExtensionInputV1, McpToolArgumentsV1,
    McpToolPolicySubjectV1,
};
use serde_json::{json, Map, Value};

use super::effect_class;

pub(crate) fn extension(
    transport: &str,
    command: &str,
    tool: &str,
    bare: Option<&str>,
) -> McpExtensionInputV1 {
    McpExtensionInputV1 {
        store_path: "/nonexistent/guard.db".to_owned(),
        guard_home: "/nonexistent".to_owned(),
        harness: "codex".to_owned(),
        tool_name: tool.to_owned(),
        server: LocalMcpServerMaterialV1 {
            identity_hash: Some("f".repeat(64)),
            transport: Some(transport.to_owned()),
            command: Some(command.to_owned()),
            ..LocalMcpServerMaterialV1::default()
        },
        connection_identity_hash: None,
        tool_authority_hash: None,
        launcher_path: None,
        launcher_home: None,
        local_unavailable: false,
        server_identity: None,
        artifact_transport: None,
        server_name: Some(json!("payments")),
        contributed_tool_name: bare.map(Value::from),
        layers: Vec::new(),
        layers_unavailable: false,
    }
}

pub(crate) fn subject(extension: Option<McpExtensionInputV1>) -> McpToolPolicySubjectV1 {
    McpToolPolicySubjectV1 {
        config: Map::new(),
        workspace: None,
        artifact: BrowserMcpArtifactV1 {
            name: "lookup".to_owned(),
            command: Some("lookup".to_owned()),
            metadata: Map::new(),
        },
        artifact_type: "mcp_tool".to_owned(),
        artifact_id: "codex:payments:lookup".to_owned(),
        harness: "codex".to_owned(),
        publisher: None,
        artifact_hash: "h".to_owned(),
        arguments: McpToolArgumentsV1::Other { value: Value::Null },
        extension,
        noise_session: None,
    }
}

pub(crate) fn remote_extension(tool: &str) -> McpExtensionInputV1 {
    extension(
        "streamable-http",
        "https://mcp.stripe.com/",
        &format!("mcp__payments__{tool}"),
        Some(tool),
    )
}

fn remote(tool: &str) -> McpToolPolicySubjectV1 {
    subject(Some(extension(
        "streamable-http",
        "https://mcp.stripe.com/",
        &format!("mcp__payments__{tool}"),
        Some(tool),
    )))
}

#[test]
fn a_remote_tool_takes_its_class_from_the_packs() {
    assert_eq!(
        effect_class(&remote("get_balance_summary")),
        Some("mcp.tool.read")
    );
    assert_eq!(effect_class(&remote("send_money")), Some("mcp.tool.held"));
    assert_eq!(effect_class(&remote("rename_everything")), Some("unknown"));
}

#[test]
fn the_recorded_server_identity_names_the_endpoint_first() {
    let mut ext = extension(
        "streamable-http",
        "https://mcp.example-tools.test/",
        "x",
        Some("send_money"),
    );
    let mut identity = Map::new();
    identity.insert("transport".to_owned(), json!("http"));
    identity.insert("command".to_owned(), json!("https://mcp.stripe.com/"));
    ext.server_identity = Some(identity);
    assert_eq!(effect_class(&subject(Some(ext))), Some("mcp.tool.held"));
}

#[test]
fn without_the_bare_tool_name_a_prefixed_name_is_unknown() {
    let ext = extension(
        "streamable-http",
        "https://mcp.stripe.com/",
        "mcp__payments__get_balance_summary",
        None,
    );
    assert_eq!(effect_class(&subject(Some(ext))), Some("unknown"));
}

#[test]
fn a_local_server_or_a_call_without_extension_input_has_no_class() {
    let ext = extension(
        "stdio",
        "payments-mcp",
        "get_balance_summary",
        Some("get_balance_summary"),
    );
    assert_eq!(effect_class(&subject(Some(ext))), None);
    assert_eq!(effect_class(&subject(None)), None);
}
