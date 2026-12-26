use super::*;
use crate::cloud_pack_explain::shipped_packs;
use guard_contracts::EffectRegistry;

fn effect(url: &str, tool: &str) -> Option<&'static str> {
    remote_mcp_effect(shipped_packs(), url, tool)
}

#[test]
fn a_pack_read_tool_is_a_read_and_any_other_class_is_held() {
    assert_eq!(
        effect("https://mcp.stripe.com/", "get_balance_summary"),
        Some(MCP_TOOL_READ)
    );
    assert_eq!(
        effect("https://mcp.stripe.com/", "send_money"),
        Some(MCP_TOOL_HELD)
    );
    assert_eq!(
        effect("https://mcp.stripe.com/", "setup_recipient"),
        Some(MCP_TOOL_HELD)
    );
    assert_eq!(
        effect("https://mcp.box.com/", "search_files_keyword"),
        Some(MCP_TOOL_READ)
    );
}

#[test]
fn a_remote_tool_no_pack_names_is_unknown() {
    // The pack's host, but a tool it does not name.
    assert_eq!(
        effect("https://mcp.stripe.com/", "drop_everything"),
        Some(MCP_TOOL_UNKNOWN)
    );
    // A read tool's name on a host no pack lists.
    assert_eq!(
        effect("https://mcp.example-tools.test/mcp", "get_balance_summary"),
        Some(MCP_TOOL_UNKNOWN)
    );
    // Tool names are exact: case and separators are part of the name.
    assert_eq!(
        effect("https://mcp.stripe.com/", "Get_Balance_Summary"),
        Some(MCP_TOOL_UNKNOWN)
    );
    assert_eq!(
        effect("https://mcp.stripe.com/", "get-balance-summary"),
        Some(MCP_TOOL_UNKNOWN)
    );
}

#[test]
fn the_host_match_is_exact_after_normalisation() {
    assert_eq!(
        effect("https://MCP.Stripe.com./", "get_balance_summary"),
        Some(MCP_TOOL_READ)
    );
    assert_eq!(
        effect(
            "https://mcp.stripe.com.example-tools.test/",
            "get_balance_summary"
        ),
        Some(MCP_TOOL_UNKNOWN)
    );
    assert_eq!(
        effect("https://evil-mcp.stripe.com/", "get_balance_summary"),
        Some(MCP_TOOL_UNKNOWN)
    );
}

#[test]
fn a_server_guard_launches_locally_has_no_class() {
    for url in ["npx", "", "/opt/tools/server", "stdio://local"] {
        assert_eq!(effect(url, "get_balance_summary"), None, "{url}");
    }
}

#[test]
fn an_http_server_no_pack_can_vouch_for_is_unknown() {
    for url in [
        "http://mcp.stripe.com/",
        "HTTPS://localhost/mcp",
        "https://mcp.stripe.com:8443/",
        "https://10.0.0.1/mcp",
    ] {
        assert_eq!(
            effect(url, "get_balance_summary"),
            Some(MCP_TOOL_UNKNOWN),
            "{url}"
        );
    }
}

#[test]
fn a_wildcard_pack_host_stands_for_one_label() {
    let mut pack = shipped_packs()
        .iter()
        .find(|pack| pack.hosts.iter().any(|host| host == "mcp.box.com"))
        .cloned()
        .expect("box pack");
    pack.hosts = vec!["{tenant}.mcp.example-tools.test".to_owned()];
    let packs = [pack];
    let read = |url| remote_mcp_effect(&packs, url, "search_files_keyword");
    assert_eq!(
        read("https://acme.mcp.example-tools.test/"),
        Some(MCP_TOOL_READ)
    );
    assert_eq!(
        read("https://a.b.mcp.example-tools.test/"),
        Some(MCP_TOOL_UNKNOWN)
    );
    assert_eq!(
        read("https://mcp.example-tools.test/"),
        Some(MCP_TOOL_UNKNOWN)
    );
}

#[test]
fn every_shipped_remote_tool_gets_a_registry_class_matching_its_facts() {
    let registry = EffectRegistry::built_in();
    let mut seen = 0;
    for pack in shipped_packs() {
        for action in &pack.actions {
            let Executor::RemoteMcp { tool } = &action.executor else {
                continue;
            };
            for host in &pack.hosts {
                if host.starts_with('{') {
                    continue;
                }
                let class = effect(&format!("https://{host}/"), tool).expect("remote endpoint");
                assert!(registry.get(class).is_some(), "{class}");
                if action.facts.class != ActionClassV2::Read {
                    assert_eq!(class, MCP_TOOL_HELD, "{host} {tool}");
                }
                seen += 1;
            }
        }
    }
    assert!(seen > 100, "{seen}");
}
