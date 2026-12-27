use super::*;

pub(crate) fn membership_updates(home: &Path, network_id: &str, devices: bool) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    let state = load(home);
    let Some(network) = state
        .networks
        .iter()
        .find(|network| network.network_id == network_id)
    else {
        return (404, json!({"error":"network_not_found"}));
    };
    if devices {
        let group = match restore_group(&state, network_id) {
            Ok(group) if !state.recovery.required && group.require_active().is_ok() => group,
            _ => return (409, json!({"error":"network_mls_state_invalid"})),
        };
        let owner = owner_signer(&state, network).is_ok();
        let mut peers = Vec::new();
        let mut local = None;
        for (index, own, code) in group.device_codes() {
            if own {
                local = Some(code);
            } else if owner {
                peers.push(json!({"member_index":index,"code":code}));
            }
        }
        return (
            200,
            json!({"network_id":network_id,"epoch":group.current_epoch(),"local":local,"peers":peers}),
        );
    }
    let signer = match owner_signer(&state, network) {
        Ok(signer) => signer,
        Err(answer) => return answer,
    };
    let mut updates = network.mls_add_updates.clone();
    for receipt in &network.mls_removal_receipts {
        let Ok(commit) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&receipt.commit)
        else {
            return (409, json!({"error":"network_mls_state_invalid"}));
        };
        updates.push(signed_update(
            &signer,
            network_id,
            receipt.committed_epoch,
            &commit,
        ));
    }
    updates.sort_by_key(|update| update.mls_epoch);
    (200, json!({"items":updates,"plaintext":false}))
}
