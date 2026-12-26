use super::*;

#[test]
fn relay_command_and_feature_names_are_stable() {
    assert_eq!(RELAY_COMMAND, "mcp-relay");
    assert_eq!(RELAY_FEATURE, "mcp-stdio-relay-v1");
    assert_eq!(
        NO_PYTHON_HANDOFF_FEATURE,
        "mcp-stdio-relay-no-python-handoff-v1"
    );
}

#[test]
fn the_relay_is_advertised() {
    assert!(crate::resident_protocol::capabilities()
        .features
        .iter()
        .any(|feature| feature == RELAY_FEATURE));
    assert!(crate::resident_protocol::capabilities()
        .features
        .iter()
        .any(|feature| feature == NO_PYTHON_HANDOFF_FEATURE));
}

#[test]
fn an_unparseable_proxy_argv_exits_with_a_usage_status() {
    let argv: Vec<String> = ["python", "guard", "codex-mcp-proxy", "--surprise=1"]
        .iter()
        .map(|token| (*token).to_owned())
        .collect();
    assert_eq!(run(&argv), 2);
    assert_eq!(run(&["python".to_owned(), "guard".to_owned()]), 2);
}

#[test]
fn eligible_start_refuses_initialize_before_managed_setup_warming_or_spawn() {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use crate::mcp_relay_args::parse;
    use crate::mcp_relay_box::{guarded_argv, Facts};
    use crate::mcp_relay_host::LineHost;
    use crate::mcp_relay_launch::Launch;
    use serde_json::{json, Value};

    let argv: Vec<String> = [
        "python",
        "guard",
        "codex-mcp-proxy",
        "--guard-home=/guard/home",
        "--server-name=files",
        "--config-path=/project/config.toml",
        "--command=/usr/bin/env",
    ]
    .iter()
    .map(|token| (*token).to_owned())
    .collect();
    let args = parse(&argv).unwrap();
    let launch = Launch {
        argv: vec![args.command.clone()],
        launch_env: BTreeMap::new(),
        child_env: BTreeMap::new(),
        identity: Value::Null,
        cwd: PathBuf::from("/project"),
    };
    let facts = Facts {
        local: true,
        linux: true,
        entry_on: true,
        box_available: true,
        at_workspace: true,
        reachable: true,
    };
    let mut output = Vec::new();
    let request = b"{\"jsonrpc\":\"2.0\",\"id\":17,\"method\":\"initialize\"}\n";
    let status = session::start(
        &args,
        launch,
        |_, launch| guarded_argv(&facts, &launch.argv),
        || LineHost::spawn(&request[..], &mut output),
        |_| panic!("managed setup, daemon warming and child spawn must not be reached"),
    );
    assert_eq!(status, 1);
    let response: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(response["jsonrpc"], json!("2.0"));
    assert_eq!(response["id"], json!(17));
    assert_eq!(response["error"]["code"], json!(-32000));
    let message = response["error"]["message"].as_str().unwrap();
    assert!(message.contains("MCP server 'files' did not start"));
    assert!(message.contains("final launch identity and call settlement"));
    assert!(message.contains("not run outside the sandbox"));
    assert!(response.get("result").is_none());
}
