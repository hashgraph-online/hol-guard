//! The local Dashboard projection for experimental Network state.
use super::core::{invite_public_key, load};
use super::*;

pub(crate) fn status(home: &Path) -> (u16, Value) {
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
            .map(|routing| routing.context_recipients()).unwrap_or_default();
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
            let current_epoch = window.map(|window| window.epoch).or_else(|| {
                restore_group(&state, &network.network_id).ok().map(|group| group.current_epoch())
            });
            let mut item = item;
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
    (
        200,
        json!({"schema_version":AGENT_NETWORK_ENVELOPE_SCHEMA_V1,"alpha_eligible":true,"enabled":true,"enrollment_auth":"cloud_dpop_v1","device_key_id":state.device_key_id,"networks":state.networks.len(),"local_networks":local_networks,"pending_envelopes":state.pending.len(),"agents":state.agents.len(),"work":state.work.len(),"hook_effects":state.hook_effects.len(),"audit":state.audit.len(),"recovery_required":state.recovery.required,"secure_storage":"encrypted_local_state","capability":"alpha","broker":"ciphertext-only"}),
    )
}
