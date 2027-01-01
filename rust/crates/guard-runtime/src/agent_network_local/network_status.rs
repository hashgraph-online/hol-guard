//! The local Dashboard projection for experimental Cluster state.
use super::core::{invite_public_key, load};
use super::*;

// Later invites advance the epoch while earlier recipients can still join.
// Removing a member clears its receipt response in remove_member.
// The Welcome and key material stay in the encrypted receipt.
#[cfg(feature = "agent_network_mls")]
fn attach_confirmations(state: &State, network: &Network, epoch: u64, item: &mut Value) {
    let Some(recipients) = item["context_recipients"].as_array_mut() else {
        return;
    };
    let now = chrono::Utc::now();
    for receipt in &state.mls_invite_receipts {
        if receipt.network_id != network.network_id
            || !chrono::DateTime::parse_from_rfc3339(&receipt.expires_at).is_ok_and(|end| end > now)
        {
            continue;
        }
        let Some(reply) = receipt.response.as_ref() else {
            continue;
        };
        if reply["invite_queued"] != true
            || !matches!(reply["mls_epoch"].as_u64(), Some(start) if start > 0 && start <= epoch)
        {
            continue;
        }
        if let Some(peer) = recipients.iter_mut().find(|r| {
            r["local_label"].is_string()
                && r["key_id"]
                    .as_str()
                    .is_some_and(|id| id.as_bytes() == receipt.recipient_key_id)
        }) {
            peer["confirmation"] = json!({
                "network_id": network.network_id,
                "owner_fingerprint_sha256": reply["invite"]["owner_fingerprint_sha256"],
                "expires_at": receipt.expires_at,
            });
        }
    }
}

/// Apps with settings in this home folder, whether or not Guard protects them.
/// A hint for what to offer. It reads no settings and grants nothing.
#[cfg(any(
    all(target_os = "macos", feature = "agent_network_mls"),
    all(test, unix)
))]
fn used_apps(home: &Path) -> Vec<&'static str> {
    [
        ("claude-code", ".claude.json"),
        ("codex", ".codex"),
        ("cursor", ".cursor"),
        ("gemini", ".gemini"),
        ("grok", ".grok"),
        ("muse", ".config/muse"),
        ("omp", ".omp"),
    ]
    .into_iter()
    .filter(|(_, path)| {
        home.join(path)
            .symlink_metadata()
            .is_ok_and(|m| m.is_dir() || (path.ends_with(".json") && m.is_file()))
    })
    .map(|(app, _)| app)
    .collect()
}

// Local inventory only. These hints never select an executable or confer access.
#[cfg(any(target_os = "macos", all(test, unix)))]
fn desktop_apps(root: &Path) -> Vec<&'static str> {
    use std::os::unix::fs::PermissionsExt;

    let directory = |path: &Path| path.symlink_metadata().is_ok_and(|m| m.is_dir());
    [("muse", "Muse"), ("grok_bot", "Grok Bot")]
        .into_iter()
        .filter_map(|(id, name)| {
            let bundle = root.join(format!("{name}.app"));
            let contents = bundle.join("Contents");
            let bin = contents.join("MacOS");
            (directory(&bundle)
                && directory(&contents)
                && directory(&bin)
                && contents
                    .join("Info.plist")
                    .symlink_metadata()
                    .is_ok_and(|m| m.is_file())
                && bin
                    .join(name)
                    .symlink_metadata()
                    .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0))
            .then_some(id)
        })
        .collect()
}

#[cfg(all(test, unix))]
#[test]
fn apps_are_offered_once_they_have_settings_here() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    assert!(used_apps(home).is_empty());
    std::fs::write(home.join(".claude.json"), "{}").unwrap();
    std::fs::create_dir(home.join(".cursor")).unwrap();
    // A plain file where an app keeps its folder says nothing about that app.
    std::fs::write(home.join(".gemini"), "").unwrap();
    assert_eq!(used_apps(home), ["claude-code", "cursor"]);
}

#[cfg(all(test, unix))]
#[test]
fn desktop_hints_require_local_bundles_and_never_expose_paths() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let root = tempfile::tempdir().unwrap();
    let apps = root.path();
    let contents = apps.join("Muse.app/Contents");
    let bin = contents.join("MacOS/Muse");
    std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
    std::fs::write(contents.join("Info.plist"), b"").unwrap();
    std::fs::write(&bin, b"").unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(desktop_apps(apps).is_empty());
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700)).unwrap();
    symlink(apps.join("Muse.app"), apps.join("Grok Bot.app")).unwrap();
    std::fs::hard_link(&bin, contents.join("MacOS/Grok Bot")).unwrap();
    assert_eq!(desktop_apps(apps), ["muse"]);
}

// Local selection only. This neither grants relay access nor names a running app.
#[cfg(feature = "agent_network_mls")]
pub(super) fn device_reference(state: &State, network_id: &str) -> Option<String> {
    if state.recovery.required {
        return None;
    }
    let key = invite_public_key(&state.device_secret)?;
    let digest = crate::package_authority_op::request_digest_with_limit(
        &("guard-cluster-device-v1", network_id, key),
        1024,
    )
    .ok()?;
    Some(format!("device:{}", digest.strip_prefix("sha256:")?))
}

pub(crate) fn status(home: &Path, local_dashboard: bool) -> (u16, Value) {
    if !crate::guard_config_load::network_alpha_eligible() {
        return (404, json!({"error":"not_found"}));
    }
    let enabled = crate::guard_config_load::agent_networks_enabled(home);
    if !enabled {
        return (
            200,
            json!({"schema_version":AGENT_NETWORK_ENVELOPE_SCHEMA_V1,"alpha_eligible":true,"enabled":false,"device_key_id":null,"networks":0,"pending_envelopes":0,"agents":0,"work":0,"hook_effects":0,"audit":0,"recovery_required":false,"secure_storage":"encrypted_local_state","capability":"alpha","broker":"ciphertext-only"}),
        );
    }
    let state = load(home);
    let local_public_key = invite_public_key(&state.device_secret);
    let local_networks: Vec<_> = state.networks.iter().map(|network| {
        #[cfg(feature = "agent_network_mls")]
        let recipients = network.membership_routing.as_ref().filter(|_| !state.recovery.required)
            .map(|routing| routing.context_recipients(local_dashboard)).unwrap_or_default();
        #[cfg(not(feature = "agent_network_mls"))]
        let recipients: Vec<Value> = Vec::new();
        let item = json!({
            "network_id": network.network_id,
            "display_name": network.display_name,
            "can_invite": network.owner_public_key.is_some() && network.owner_public_key == local_public_key,
            "context_recipients": recipients,
        });
        #[cfg(feature = "agent_network_mls")]
        {
            use super::mls_lifecycle::{restore_group, APPLICATION_SENDS_PER_EPOCH};
            let window = state.mls_send_windows.get(&network.network_id);
            let inspect = window.is_none() || (local_dashboard && !state.recovery.required
                && window.is_some_and(|w| w.epoch > 0)
                && (recipients.is_empty() || !network.mls_received_updates.is_empty()));
            let group = inspect.then(|| restore_group(&state, &network.network_id).ok()).flatten();
            let current_epoch = window.map(|window| window.epoch)
                .or_else(|| group.as_ref().map(|group| group.current_epoch()));
            let mut item = item;
            if local_dashboard && current_epoch.is_some() {
                if group.as_ref().is_some_and(|g| g.membership_removed()) {
                    return json!({
                        "network_id": network.network_id,
                        "display_name": network.display_name,
                        "can_invite": false,
                        "membership_removed": true,
                        "messaging_setup": false,
                        "mls_epoch": current_epoch,
                    });
                }
                // A key update advances the epoch even when the owner is alone.
                let has_peer = !state.recovery.required
                    && current_epoch.is_some_and(|epoch| epoch > 0)
                    && (!inspect || group.as_ref().is_some_and(|group| {
                        group.require_active().is_ok() && group.has_peer()
                    }));
                item["messaging_setup"] = json!(has_peer);
                if has_peer && item["can_invite"] == true {
                    if let Some(epoch) = current_epoch {
                        attach_confirmations(&state, network, epoch, &mut item);
                    }
                }
                if let Some(reference) = device_reference(&state, &network.network_id) {
                    item["device_enrollment_ref"] = json!(reference);
                    #[cfg(target_os = "macos")]
                    {
                        item["local_app_setup"] = json!(true);
                        item["can_start_codex"] = json!(crate::swarm_op::cluster_launcher("codex").is_some());
                        item["can_start_omp"] = json!(crate::swarm_op::cluster_launcher("omp").is_some());
                    }
                }
            }
            if !state.recovery.required {
                item["pending_context_sends"] = json!(super::broker::context_dispatch::pending_sends(
                    &state, &network.network_id,
                ));
            }
            item["mls_epoch"] = json!(current_epoch);
            item["mls_epoch_update_required"] = json!(current_epoch.is_some()
                && window.is_none_or(|window| window.prepared >= APPLICATION_SENDS_PER_EPOCH));
            item
        }
        #[cfg(not(feature = "agent_network_mls"))]
        item
    }).collect();
    let mut body = json!({"schema_version":AGENT_NETWORK_ENVELOPE_SCHEMA_V1,"alpha_eligible":true,"enabled":true,"enrollment_auth":"cloud_dpop_v1","device_key_id":state.device_key_id,"networks":state.networks.len(),"local_networks":local_networks,"pending_envelopes":state.pending.len(),"agents":state.agents.len(),"work":state.work.len(),"hook_effects":state.hook_effects.len(),"audit":state.audit.len(),"recovery_required":state.recovery.required,"secure_storage":"encrypted_local_state","capability":"alpha","broker":"ciphertext-only"});
    if local_dashboard && !state.recovery.required {
        #[cfg(feature = "agent_network_mls")]
        {
            body["enrollment_provisioned"] = json!(capability(home).0 == 200);
            body["enrollment_available"] = json!(true);
        }
        #[cfg(target_os = "macos")]
        let apps = desktop_apps(Path::new("/Applications"));
        #[cfg(not(target_os = "macos"))]
        let apps: Vec<&str> = Vec::new();
        if !apps.is_empty() {
            body["desktop_apps"] = json!(apps);
        }
        // Apps Guard can start by itself, so a first question needs no Cluster yet.
        #[cfg(all(target_os = "macos", feature = "agent_network_mls"))]
        {
            body["startable_apps"] = json!(["codex", "omp"]
                .into_iter()
                .filter(|app| crate::swarm_op::cluster_launcher(app).is_some())
                .collect::<Vec<_>>());
            if let Some(user) = crate::browser_driver_connect::Environment::current() {
                body["used_apps"] = json!(used_apps(&user.home));
            }
        }
    }
    (200, body)
}
