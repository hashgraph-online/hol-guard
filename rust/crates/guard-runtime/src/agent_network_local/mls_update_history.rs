use super::*;

pub(crate) fn membership_updates(home: &Path, network_id: &str) -> (u16, Value) {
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
