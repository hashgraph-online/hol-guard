//! Pinned catalog identity is recognition, never package authenticity.
use super::*;
use crate::mcp_decision::build_mcp_server_identity;

fn rei() -> Owned {
    let payload: Value = serde_json::from_str(include_str!(
        "../../../../contributions/mcp-servers/mcp.rei-skills.json"
    ))
    .unwrap();
    assert_eq!(payload["trustClass"], "external");
    assert_eq!(payload["activation"], "opt-in");
    assert_eq!(payload["launch"]["package"], "rei-skills@6.2.0");
    owned(&json!({
        "catalog_id": "command.mcp-unit", "trust_class": payload["trustClass"],
        "mcp": {"surface": "mcp", "mcp_launch": payload["launch"], "mcp_tools": payload["tools"]}
    }))
}

fn identity(args: &[&str]) -> Value {
    identity_with_env_keys(args, &[])
}

fn identity_with_env_keys(args: &[&str], keys: &[String]) -> Value {
    let args = args.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let identity = build_mcp_server_identity("", "npx", &args, "stdio", None, keys);
    json!({"command": identity.command, "transport": identity.transport,
        "package_name": identity.package_name, "package_version": identity.package_version,
        "package_source": identity.package_source, "env_keys": identity.env_keys})
}

#[test]
fn pinned_rei_launch_tightens_install_and_unknown_tools_for_all_versions() {
    let item = rei();
    for selector in ["rei-skills@6.2.0", "rei-skills", "rei-skills@6.3.0"] {
        let identity = identity(&["-y", selector, "mcp"]);
        assert_eq!(identity["package_name"], "rei-skills");
        for lockdown in [false, true] {
            for tool in ["rei_install_skill", "unlisted_tool"] {
                for action in ["allow", "warn"] {
                    assert_eq!(
                        decide_one(&item, identity.clone(), action, tool, lockdown),
                        Some("review"),
                        "{selector} {tool} {action} {lockdown}"
                    );
                }
                for action in ["review", "require-reapproval", "block"] {
                    assert_eq!(
                        decide_one(&item, identity.clone(), action, tool, lockdown),
                        None
                    );
                }
            }
            for tool in item.mcp.mcp_tools.iter().filter(|t| t.state == "inherit") {
                assert_eq!(
                    decide_one(&item, identity.clone(), "review", &tool.name, lockdown),
                    None
                );
            }
        }
    }
}

#[test]
fn pinned_rei_is_inert_without_local_admin_enable_or_when_disabled() {
    let item = rei();
    let items = borrowed(std::slice::from_ref(&item));
    let identity = identity(&["-y", "rei-skills@6.2.0", "mcp"]);
    let tool = json!("rei_install_skill");
    for control_layers in [
        vec![],
        layers(&json!([{
            "kind": "signed-cloud", "global_lockdown": false,
            "controls": [{"target_id": "command.mcp-unit", "state": "enabled"}]
        }])),
        layers(&json!([{
            "kind": "local-admin", "global_lockdown": false,
            "controls": [{"target_id": "command.mcp-unit", "state": "enabled"}]
        }, {
            "kind": "signed-cloud", "global_lockdown": false,
            "controls": [{"target_id": "command.mcp-unit", "state": "disabled"}]
        }])),
    ] {
        let input = ContributedMcpInput {
            current_action: "allow",
            server_identity: identity.as_object(),
            artifact_transport: None,
            server_name: None,
            tool_name: Some(&tool),
            layers: &control_layers,
        };
        assert!(decide_contributed_mcp(&items, &input).is_none());
    }
}

#[test]
fn pinned_package_allow_requires_the_declared_selector_and_existing_source_checks() {
    // Synthetic allow row probes the shared boundary; REI declares no allow rows.
    let item = program_item(
        launch("package-launcher", Some("npx"), Some("rei-skills@6.2.0")),
        &[("read", "allow"), ("other", "review")],
        "external",
    );
    assert_eq!(
        decide_one(
            &item,
            identity(&["-y", "rei-skills@6.2.0", "mcp"]),
            "review",
            "read",
            false
        ),
        Some("allow")
    );
    for args in [
        vec!["-y", "rei-skills", "mcp"],
        vec!["-y", "rei-skills@6.3.0", "mcp"],
        vec!["-y", "other-package@6.2.0", "mcp"],
        vec!["-y", "rei-skills@npm:other-package@6.2.0", "mcp"],
        vec!["-y", "alias@npm:rei-skills@6.2.0", "mcp"],
        vec!["-y", "rei-skills@", "mcp"],
        vec!["-y", "rei-skills@@6.2.0", "mcp"],
        vec!["-y", "rei-skills@file:../local", "mcp"],
        vec![
            "-y",
            "--registry",
            "https://registry.example",
            "rei-skills@6.2.0",
            "mcp",
        ],
        vec![
            "-y",
            "--userconfig",
            "/tmp/npmrc",
            "rei-skills@6.2.0",
            "mcp",
        ],
    ] {
        assert_eq!(
            decide_one(&item, identity(&args), "review", "read", false),
            None,
            "{args:?}"
        );
    }
    for (key, value) in [
        ("transport", json!("http")),
        ("transport", Value::Null),
        ("command", json!("uvx")),
        ("package_name", Value::Null),
        ("package_source", json!("custom")),
        ("env_keys", json!(["NPM_CONFIG_REGISTRY"])),
    ] {
        let mut id = identity(&["-y", "rei-skills@6.2.0", "mcp"]);
        id[key] = value;
        assert_eq!(
            decide_one(&item, id, "review", "read", false),
            None,
            "{key}"
        );
    }
    assert_eq!(
        decide_one(&item, Value::Null, "review", "read", false),
        None
    );
    assert_eq!(
        decide_one(
            &item,
            identity(&["-y", "rei-skills@6.2.0", "mcp"]),
            "review",
            "read",
            true
        ),
        None
    );
}

#[test]
fn pinned_catalog_does_not_claim_another_package() {
    for selector in [
        "different-package@6.2.0",
        "alias@npm:rei-skills@6.2.0",
        "rei-skills@@6.2.0",
        "https://example.com/rei-skills.tgz",
    ] {
        assert_eq!(
            decide_one(
                &rei(),
                identity(&["-y", selector, "mcp"]),
                "allow",
                "rei_install_skill",
                false
            ),
            None,
            "{selector}"
        );
    }
}

fn decide_with_artifact_transport(
    item: &Owned,
    identity: &Value,
    artifact_transport: Option<&Value>,
    action: &str,
    tool_name: &str,
) -> Option<&'static str> {
    let items = borrowed(std::slice::from_ref(item));
    let control_layers = enabled_unit(false);
    let tool = json!(tool_name);
    let input = ContributedMcpInput {
        current_action: action,
        server_identity: identity.as_object(),
        artifact_transport,
        server_name: None,
        tool_name: Some(&tool),
        layers: &control_layers,
    };
    decide_contributed_mcp(&items, &input).map(|outcome| outcome.action)
}

#[test]
fn explicit_npm_selector_allow_requires_consistent_configured_source_evidence() {
    let item = program_item(
        launch("package-launcher", Some("npx"), Some("rei-skills@6.2.0")),
        &[("read", "allow"), ("other", "review"), ("blocked", "block")],
        "external",
    );
    let args = ["-y", "rei-skills@6.2.0", "mcp"];
    let id = identity(&args);
    // A missing artifact transport is supported by older requests. An explicit
    // normalized stdio value agrees with the configured server.
    for observed in [None, Some(json!("stdio")), Some(json!(" STDIO "))] {
        assert_eq!(
            decide_with_artifact_transport(&item, &id, observed.as_ref(), "review", "read"),
            Some("allow")
        );
    }
    for observed in [
        json!("http"),
        json!("sse"),
        json!(""),
        Value::Null,
        json!(false),
    ] {
        assert_eq!(
            decide_with_artifact_transport(&item, &id, Some(&observed), "review", "read"),
            None
        );
        assert_eq!(
            decide_with_artifact_transport(&item, &id, Some(&observed), "allow", "other"),
            Some("review")
        );
        assert_eq!(
            decide_with_artifact_transport(&item, &id, Some(&observed), "review", "blocked"),
            Some("block")
        );
    }

    for key in [
        "NPM_CONFIG_REGISTRY",
        "npm_config_@example:registry",
        "YARN_RC_FILENAME",
        "BUN_CONFIG_REGISTRY",
        "BUN_INSTALL",
        "HOME",
        "USERPROFILE",
        "HOMEDRIVE",
        "HOMEPATH",
        "APPDATA",
        "LOCALAPPDATA",
        "XDG_CONFIG_HOME",
        "XDG_CONFIG_DIRS",
        "NODE_OPTIONS",
        "NODE_PATH",
        "NODE_TLS_REJECT_UNAUTHORIZED",
        "PREFIX",
        "DESTDIR",
        "pnpm_config_registry",
        "COREPACK_NPM_REGISTRY",
        "PATH",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "BASH_ENV",
        "COMSPEC",
    ] {
        let id = identity_with_env_keys(&args, &[key.to_owned()]);
        assert_eq!(id["env_keys"], json!([key]));
        assert_eq!(
            decide_one(&item, id.clone(), "review", "read", false),
            None,
            "{key}"
        );
        assert_eq!(
            decide_one(&item, id, "allow", "other", false),
            Some("review"),
            "{key}"
        );
    }
    let ordinary = identity_with_env_keys(&args, &["REDIS_URL".to_owned()]);
    assert_eq!(
        decide_one(&item, ordinary, "review", "read", false),
        Some("allow")
    );
    for size in [256, 257] {
        let keys = (0..size)
            .map(|i| format!("FIXTURE_KEY_{i}"))
            .collect::<Vec<_>>();
        let id = identity_with_env_keys(&args, &keys);
        assert_eq!(
            decide_one(&item, id, "review", "read", false),
            (size == 256).then_some("allow")
        );
    }
    for spelling in ["REI-SKILLS", " rei-skills", "rei-skills "] {
        let mut id = identity(&args);
        id["package_name"] = json!(spelling);
        assert_eq!(decide_one(&item, id, "review", "read", false), None);
    }
}

#[test]
fn a_prefixed_exact_version_needs_the_same_source_evidence() {
    let item = program_item(
        launch("package-launcher", Some("npx"), Some("rei-skills@v6.2.0")),
        &[("read", "allow")],
        "external",
    );
    let args = ["-y", "rei-skills@v6.2.0", "mcp"];
    assert_eq!(
        decide_one(&item, identity(&args), "review", "read", false),
        Some("allow")
    );
    let id = identity_with_env_keys(&args, &["HOME".to_owned()]);
    assert_eq!(decide_one(&item, id, "review", "read", false), None);
    // The parser keeps the `@` of these spellings in the name, so they never
    // match the entry and stay under review.
    for spelling in ["rei-skills@=6.2.0", "rei-skills@=v6.2.0"] {
        let id = identity(&["-y", spelling, "mcp"]);
        assert_eq!(decide_one(&item, id, "review", "read", false), None);
    }
}

#[test]
fn unversioned_and_range_allow_keep_their_prior_environment_contract() {
    let item = program_item(
        launch("package-launcher", Some("npx"), Some("rei-skills")),
        &[("read", "allow")],
        "external",
    );
    let id = identity_with_env_keys(&["-y", "rei-skills", "mcp"], &["HOME".to_owned()]);
    assert_eq!(
        decide_one(&item, id, "review", "read", false),
        Some("allow")
    );

    let range = program_item(
        launch("package-launcher", Some("npx"), Some("rei-skills@^6.2.0")),
        &[("read", "allow")],
        "external",
    );
    let id = identity_with_env_keys(&["-y", "rei-skills@^6.2.0", "mcp"], &["HOME".to_owned()]);
    assert_eq!(
        decide_one(&range, id, "review", "read", false),
        Some("allow")
    );
}

#[test]
fn new_source_proof_guard_scope_is_exact_stable_npm_versions() {
    use crate::mcp_package_sources::exact_stable_npm_version;

    for version in ["0.0.0", "1.2.3", "12.34.56", "v1.2.3"] {
        assert!(exact_stable_npm_version(version), "{version}");
    }
    for version in [
        "",
        "latest",
        "^1.2.3",
        "~1.2.3",
        "*",
        "1.2",
        "01.2.3",
        "1.02.3",
        "1.2.3\n",
        "1.2.3-rc.1",
        "1.2.3+build",
        "v1.2",
        "vv1.2.3",
        "v=1.2.3",
        "v^1.2.3",
    ] {
        assert!(!exact_stable_npm_version(version), "{version}");
    }
}
