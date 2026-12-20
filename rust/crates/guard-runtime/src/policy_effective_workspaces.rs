//! The local publisher reads home and workspace policy under one machine policy.

use std::path::PathBuf;

use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::guard_config_load::load_under;
use crate::managed_policy_floor::effective_managed_policy;
use crate::managed_policy_load::{load_managed_policy, ManagedPolicySource};

use super::{
    observed, observed::Observed, publication, views, Fail, CONFIG_BUDGET_BYTES, POLICY_INVALID,
};

// Only the policy and direct-lane fields charged to the publication budget.
const PUBLICATION_FIELDS: &[&str] = &[
    "artifact_actions",
    "blocked_request_mode",
    "changed_hash_action",
    "default_action",
    "harness_actions",
    "harness_postures",
    "harness_risk_actions",
    "managed_locked_settings",
    "managed_policy_hash",
    "managed_policy_status",
    "mcp_provider_actions",
    "mcp_provider_catalog_hash",
    "mcp_tool_actions",
    "mode",
    "new_network_domain_action",
    "protection_posture",
    "protection_posture_explicit",
    "publisher_actions",
    "receipt_redaction_level",
    "risk_actions",
    "sandbox_analysis",
    "security_level",
    "subprocess_action",
    "unknown_publisher_action",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PublicationSource {
    guard_home: PathBuf,
    workspaces: Vec<PathBuf>,
    #[serde(default)]
    read_mcp_store: bool,
}

pub(super) fn publish(
    source: PublicationSource,
    observed: Option<Observed>,
) -> Result<Map<String, Value>, Fail> {
    if !source.guard_home.is_absolute() || source.workspaces.iter().any(|path| !path.is_absolute())
    {
        return Err(POLICY_INVALID);
    }
    let observed = if source.read_mcp_store {
        if observed.is_some() {
            return Err(POLICY_INVALID);
        }
        Some(observed::read_store(&source.guard_home)?)
    } else {
        observed
    };
    publish_with_authority(
        source,
        observed,
        &ManagedPolicySource::native(),
        CONFIG_BUDGET_BYTES,
    )
}

fn publish_with_authority(
    source: PublicationSource,
    observed: Option<Observed>,
    authority: &ManagedPolicySource,
    config_budget_bytes: u64,
) -> Result<Map<String, Value>, Fail> {
    let state = load_managed_policy(authority);
    let policy = effective_managed_policy(&state);
    let status = state.status.as_str();
    let hash = policy.as_ref().map(|policy| &policy.content_hash);
    let locked = policy
        .as_ref()
        .map_or_else(|| json!([]), |policy| json!(policy.locked_settings));
    let structured = json!({
        "managed_policy_status": status,
        "managed_policy_hash": hash,
        "managed_locked_settings": locked,
        "managed_policy": policy.as_ref().map(|policy| {
            let settings = policy.settings.get("data_control")
                .and_then(|control| control.get("structured_output"))
                .map_or_else(|| json!({}), |value| json!({"data_control": {"structured_output": value}}));
            json!({"content_hash": policy.content_hash, "settings": settings})
        }),
    });
    let structured = views::stable_structured_output(&structured).then_some(structured);

    let mut configs = Vec::new();
    let mut watches = Vec::new();
    // Charge the array brackets and one separator between each pair of configs.
    let mut config_bytes = 1_u64;
    for workspace in
        std::iter::once(None).chain(source.workspaces.iter().map(|p| Some(p.as_path())))
    {
        let mut loaded = load_under(&source.guard_home, workspace, policy.as_ref())
            .map_err(|_| "native_policy_snapshot_policy_unavailable")?;
        let config = loaded.as_object_mut().ok_or(POLICY_INVALID)?;
        config.insert("managed_policy_status".into(), json!(status));
        config.insert("managed_policy_hash".into(), json!(hash));
        config.insert("managed_locked_settings".into(), locked.clone());
        watches.push(
            serde_json::from_value(json!({
                "auto_revert_hours": config["watch_auto_revert_hours"],
                "protection_posture": config["protection_posture"],
                "watch_entered_at": config["watch_entered_at"],
                "harness_postures": config["harness_postures"],
                "harness_watch_entered_at": config["harness_watch_entered_at"],
            }))
            .ok(),
        );
        config.retain(|name, _| PUBLICATION_FIELDS.contains(&name.as_str()));
        config_bytes += serde_json::to_vec(config)
            .map_err(|_| POLICY_INVALID)?
            .len() as u64
            + 1;
        if config_bytes > config_budget_bytes {
            return Err("policy_effective_request_too_large");
        }
        configs.push(std::mem::take(config));
    }
    let mut result = publication(&configs, observed)?;
    let ends = signed_watch_ends(&result["policy"], views::merged_watch_deadlines(watches));
    // The views are bounded separately so they cannot crowd out policy inputs.
    result.get_mut("views").ok_or(POLICY_INVALID)?["publication_settings"] = json!({
        "structured_output": structured,
        "watch_ends": ends,
    });
    Ok(result)
}

// Compose first. A managed rule can remove an override whose home
// deadline would otherwise survive in the signed sidecar. Missing input
// expires all Watch scopes, unlike a verified Watch with no time limit.
fn signed_watch_ends(policy: &Value, deadlines: Option<Value>) -> Value {
    let mut harnesses = Map::new();
    if let Some(postures) = policy["harness_postures"].as_object() {
        for (name, posture) in postures {
            if posture != "watch" {
                continue;
            }
            match &deadlines {
                None => {
                    harnesses.insert(name.clone(), json!(0));
                }
                Some(ends) => {
                    if let Some(end) = ends["harnesses"].get(name) {
                        harnesses.insert(name.clone(), end.clone());
                    }
                }
            }
        }
    }
    let machine = deadlines.map_or(json!(0), |ends| ends["protection_posture"].clone());
    json!({"protection_posture": machine, "harnesses": harnesses})
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::managed_policy_load::MachineSystem;
    use crate::package_authority_config::{HOME_CONFIG_FILENAME, WORKSPACE_CONFIG_FILENAMES};

    #[test]
    fn signed_ends_follow_composed_postures_and_expire_unknown_inputs() {
        let policy = json!({"harness_postures": {"pi":"watch","cursor":"protected","omp":"watch"}});
        let input = json!({"protection_posture":null,"harnesses":{"pi":150,"cursor":350}});
        assert_eq!(
            signed_watch_ends(&policy, Some(input)),
            json!({"protection_posture":null,"harnesses":{"pi":150}})
        );
        assert_eq!(
            signed_watch_ends(&policy, None),
            json!({"protection_posture":0,"harnesses":{"pi":0,"omp":0}})
        );
    }

    #[test]
    fn publication_combines_workspace_policy_with_home_watch_deadlines() {
        let home = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let mut authority = ManagedPolicySource::native();
        authority.system = MachineSystem::Other;
        authority.machine_root = Some(home.path().to_owned());
        std::fs::write(
            home.path().join(HOME_CONFIG_FILENAME),
            "protection_posture = 'watch'\nwatch_entered_at = '2026-10-01T00:00:00Z'\nwatch_auto_revert_hours = 1\n",
        )
        .unwrap();
        std::fs::write(
            workspace.path().join(WORKSPACE_CONFIG_FILENAMES[1]),
            "subprocess_action = 'block'\nwatch_entered_at = '2026-09-30T23:30:00Z'\n",
        )
        .unwrap();
        let publication = publish_with_authority(
            PublicationSource {
                guard_home: home.path().to_owned(),
                workspaces: vec![workspace.path().to_owned()],
                read_mcp_store: false,
            },
            None,
            &authority,
            CONFIG_BUDGET_BYTES,
        )
        .unwrap();
        assert_eq!(publication["policy"]["subprocess_action"], "warn");
        let settings = &publication["views"]["publication_settings"];
        assert_eq!(
            settings["watch_ends"]["protection_posture"],
            1_790_814_600_000_000_i64
        );
        assert_eq!(
            settings["structured_output"]["managed_policy_status"],
            "absent"
        );
        assert_eq!(
            settings["structured_output"]["managed_locked_settings"],
            json!([])
        );
    }

    #[test]
    fn publication_views_do_not_consume_the_config_budget() {
        let home = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let mut authority = ManagedPolicySource::native();
        authority.system = MachineSystem::Other;
        authority.machine_root = Some(home.path().to_owned());
        let configs: Vec<_> = [None, Some(workspace.path())]
            .into_iter()
            .map(|workspace| {
                let loaded = load_under(home.path(), workspace, None).unwrap();
                let mut config = loaded.as_object().unwrap().clone();
                config.retain(|name, _| PUBLICATION_FIELDS.contains(&name.as_str()));
                config.insert("managed_policy_status".into(), json!("absent"));
                config.insert("managed_policy_hash".into(), Value::Null);
                config.insert("managed_locked_settings".into(), json!([]));
                config
            })
            .collect();
        let exact_budget = serde_json::to_vec(&configs).unwrap().len() as u64;
        let source = || PublicationSource {
            guard_home: home.path().to_owned(),
            workspaces: vec![workspace.path().to_owned()],
            read_mcp_store: false,
        };
        let result = publish_with_authority(source(), None, &authority, exact_budget).unwrap();
        let settings = &result["views"]["publication_settings"];
        assert!(settings["structured_output"].is_object());
        assert!(settings["watch_ends"].is_object());
        assert_eq!(
            publish_with_authority(source(), None, &authority, exact_budget - 1).unwrap_err(),
            "policy_effective_request_too_large"
        );
    }

    #[test]
    fn publication_reads_tool_and_provider_restrictions_from_the_bound_store() {
        use crate::guard_store_observed_mcp::marker_source;
        use crate::local_store_read::{schema_checksum, STORE_FILE_NAME, SUPPORTED_SCHEMA_VERSION};

        let home = tempfile::tempdir().unwrap();
        let source = || PublicationSource {
            guard_home: home.path().to_owned(),
            workspaces: Vec::new(),
            read_mcp_store: true,
        };
        assert_eq!(
            publish(source(), None).unwrap_err(),
            "native_policy_snapshot_mcp_store_schema_required"
        );
        let connection = rusqlite::Connection::open(home.path().join(STORE_FILE_NAME)).unwrap();
        connection
            .execute_batch(
                "create table local_cli_schema_migration (singleton integer, version integer, checksum text);",
            )
            .unwrap();
        connection
            .execute(
                "insert into local_cli_schema_migration values (1, ?1, ?2)",
                (
                    SUPPORTED_SCHEMA_VERSION,
                    schema_checksum(SUPPORTED_SCHEMA_VERSION),
                ),
            )
            .unwrap();
        assert_eq!(
            publish(source(), None).unwrap_err(),
            "native_policy_snapshot_policy_unavailable"
        );
        connection.execute_batch(
            "create table local_cli_observation (cli_id text, identity_hash text, surface text,
                 server_command text, server_identity_hash text, last_seen_at text);
             create table local_cli_grant (cli_id text, identity_hash text, state text);
             create table local_mcp_provider_grant (cli_id text, identity_hash text, tool_slug text, state text);
             create table local_mcp_provider_authority (cli_id text, identity_hash text, digest text);",
        ).unwrap();
        let empty = publish(source(), None).unwrap();
        assert!(empty["policy"].get("mcp_tool_actions").is_none());
        assert!(empty["policy"].get("mcp_provider_actions").is_none());
        assert!(empty["policy"].get("mcp_provider_catalog_hash").is_none());
        let marker = "observed-mcp:claude-code:mcp__composio__";
        let connector = marker_source(marker).unwrap();
        let identity = connector.identity_hash();
        let cli_id = "local-cli.composio";
        let selector = connector.action_selector("send").unwrap();
        let insertions = [
            "insert into local_cli_observation values (?1, ?2, 'mcp', ?3, null, 'today')",
            "insert into local_cli_grant values (?1, ?2, 'blocked')",
            "insert into local_mcp_provider_grant values (?1, ?2, 'send', 'block')",
            "insert into local_mcp_provider_authority values (?1, ?2, 'catalog-digest')",
        ];
        connection
            .execute(insertions[0], (cli_id, &identity, marker))
            .unwrap();
        for statement in &insertions[1..] {
            connection.execute(statement, (cli_id, &identity)).unwrap();
        }
        let digest =
            crate::guard_store_mcp_provider_reads::provider_authority_hash(&connection).unwrap();
        assert!(digest.is_string());
        let actual = publish(source(), None).unwrap();
        let policy = &actual["policy"];
        assert_eq!(
            policy["mcp_tool_actions"]["claude-code:mcp__composio__*"],
            "block"
        );
        assert_eq!(policy["mcp_provider_actions"][selector], "block");
        assert_eq!(policy["mcp_provider_catalog_hash"], digest);

        let explicit = serde_json::from_value(json!({})).unwrap();
        assert_eq!(
            publish(source(), Some(explicit)).unwrap_err(),
            POLICY_INVALID
        );
        connection
            .execute(
                "update local_cli_schema_migration set checksum = 'damaged'",
                [],
            )
            .unwrap();
        assert_eq!(
            publish(source(), None).unwrap_err(),
            "native_policy_snapshot_policy_unavailable"
        );
    }
}
