//! A dashboard grant names the peer and route. A label alone never selects a recipient.
use super::*;
use guard_context_assistance::RuntimeError;

pub(crate) fn cancel(home: &Path, effect: &Value) {
    if let Some(digest) = effect["binding"]["effect_digest"].as_str() {
        // Already submitted messages cannot be recalled.
        let _ = broker::context_dispatch::stop_delivery(home, digest, true);
    }
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Route {
    pub(crate) key_id: String,
    pub(crate) uaid: String,
    pub(crate) local_label: String,
}

pub(crate) fn current(home: &Path, network: &str, epoch: u64, routes: &[Route]) -> bool {
    let state = core::load(home);
    let Some(routing) = state
        .networks
        .iter()
        .find(|n| n.network_id == network)
        .and_then(|n| n.membership_routing.as_ref())
    else {
        return false;
    };
    let recipients = routing.context_recipients(true);
    !state.recovery.required
        && state
            .mls_send_windows
            .get(network)
            .is_some_and(|w| w.epoch == epoch)
        && routes.iter().all(|route| {
            !route.local_label.trim().is_empty()
                && recipients.iter().any(|r| {
                    r["key_id"] == route.key_id
                        && r["uaid"] == route.uaid
                        && r["local_label"] == route.local_label
                        && r["owner_questions"] == true
                })
        })
}

pub(crate) fn question(
    home: &Path,
    network: &str,
    route: &Route,
    text: &str,
    expiry: &str,
) -> Result<AgentNetworkCiphertextEnvelopeV1, RuntimeError> {
    let package = delivery::message_uuid(&mut crate::encrypted_secret_store::random_bytes(16));
    let (200, mut packet) = encrypt(
        home,
        &json!({
            "network_id":network,
            "context_documents":{"package_id":package,"recipient_key_id":route.key_id,
                "disclosure_class":"owner-question-v1","expires_at":expiry,
                "documents":[{"id":"question","text":text,"start_line":1}]}
        }),
    ) else {
        return Err(RuntimeError::ContextStale);
    };
    serde_json::from_value(packet["envelope"].take()).map_err(|_| RuntimeError::ContextStale)
}

pub(crate) fn answer(
    home: &Path,
    network: &str,
    epoch: u64,
    route: &Route,
    message: &str,
) -> Result<Option<String>, RuntimeError> {
    let state = core::load(home);
    let id = format!("answer-{message}");
    let Some(p) = state
        .context_proposals
        .iter()
        .find(|p| p.package.package_id == id)
    else {
        return Ok(None);
    };
    let source = p
        .verified_source
        .as_ref()
        .ok_or(RuntimeError::ScopeDenied)?;
    if source.network_id != network
        || source.sender_key_id != route.key_id
        || source.relay_envelope_digest.is_none()
        || p.relay_receipt.as_ref().and_then(|r| r.received_epoch) != Some(epoch)
        || p.package.disclosure_class != "answer-v1"
        || !context::context_is_current(&p.package, chrono::Utc::now())
    {
        return Err(RuntimeError::ScopeDenied);
    }
    let (200, preview) = context_workspace::preview_verified_context(&state, &id) else {
        return Err(RuntimeError::ContextStale);
    };
    if preview["ciphertext_digest"] != source.ciphertext_digest
        || preview["documents"]
            .as_array()
            .is_none_or(|docs| docs.len() != 1)
    {
        return Err(RuntimeError::ScopeDenied);
    }
    preview["documents"][0]["text"]
        .as_str()
        .filter(|s| !s.trim().is_empty() && s.len() <= 8192 && !s.contains('\0'))
        .map(|s| Some(s.to_owned()))
        .ok_or(RuntimeError::RequestInvalid)
}
