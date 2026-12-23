//! Exchange short-lived signed contact cards for an existing membership.
//! Neither preview nor verification edits the MLS group or replaces a route.
use super::*;
use crate::agent_network_local::{delivery::audit_event, mls_lifecycle::encode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Card {
    device: String,
    address: String,
    issued: i64,
    binding: String,
    signature: String,
}

fn invalid() -> (u16, Value) {
    failure(409, "network_contact_invalid")
}

impl Card {
    fn read(input: &Value, now: i64) -> Result<Self, (u16, Value)> {
        let raw = input
            .as_str()
            .filter(|s| s.len() <= 2048)
            .ok_or_else(invalid)?;
        let card: Self = serde_json::from_slice(&B64.decode(raw).map_err(|_| invalid())?)
            .map_err(|_| invalid())?;
        if !(now - 600..=now + 30).contains(&card.issued)
            || !valid_recipient_uaid(&card.address)
            || card.binding.len() != 64
            || card.device.is_empty()
            || card.device.len() > 128
            || !card.device.bytes().all(|c| c.is_ascii_graphic())
        {
            return Err(invalid());
        }
        Ok(card)
    }

    fn body(&self, context: &Value) -> Vec<u8> {
        json!([
            context,
            self.device,
            self.address,
            self.issued,
            self.binding
        ])
        .to_string()
        .into_bytes()
    }
}

pub(crate) fn setup_messaging(home: &Path, body: &Value) -> (u16, Value) {
    run(home, body).map(|v| (200, v)).unwrap_or_else(|e| e)
}

fn run(home: &Path, body: &Value) -> Reply {
    gate(home)?;
    let id = body["network_id"]
        .as_str()
        .filter(|s| s.len() <= 128)
        .ok_or_else(invalid)?;
    let _config = crate::guard_config_update::io::WriteLock::acquire(home)
        .map_err(|_| failure(409, "network_state_busy"))?;
    let _lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    gate(home)?;
    let mut state = load(home);
    if state.recovery.required {
        return Err(failure(409, "network_recovery_required"));
    }
    let group = restore_group(&state, id)?;
    group.require_active().map_err(|_| invalid())?;
    let tree = group.serialized_ratchet_tree().map_err(|_| invalid())?;
    let context = json!([
        "guard-cluster-contact/v1",
        id,
        group.current_epoch(),
        hex::encode(Sha256::digest(tree))
    ]);
    let grant = routing::routing_grant(home, &state, id)
        .filter(|g| g.relay_uaid.is_some())
        .ok_or_else(|| failure(409, "broker_pairing_required"))?;
    let now = chrono::Utc::now().timestamp();
    let make_local = |issued| -> Result<Card, (u16, Value)> {
        let mut card = Card {
            device: state.device_key_id.clone(),
            address: grant.relay_uaid.clone().ok_or_else(invalid)?,
            issued,
            binding: hex::encode(Sha256::digest(
                json!([grant.runtime_id, grant.grant_id, issued]).to_string(),
            )),
            signature: String::new(),
        };
        card.signature = encode(
            &group
                .sign_context_envelope(&card.body(&context))
                .map_err(|_| invalid())?,
        );
        Ok(card)
    };
    if body["action"] == "start" {
        exact(body, &["action", "network_id"])?;
        let bytes = serde_json::to_vec(&make_local(now)?).map_err(|_| invalid())?;
        return Ok(json!({"card":encode(&bytes)}));
    }
    let local = Card::read(&body["local"], now)?;
    let peer = Card::read(&body["peer"], now)?;
    // Regenerate the deterministic local Ed25519 card from the active grant.
    // Never accept a caller-selected local address, profile or signature.
    let expected = make_local(local.issued)?;
    if local.body(&context) != expected.body(&context)
        || expected.signature != local.signature
        || !valid_peer_address(&grant, &peer.address)
        || !group.verify_peer_signature(
            peer.device.as_bytes(),
            &peer.body(&context),
            &B64.decode(&peer.signature).map_err(|_| invalid())?,
        )
    {
        return Err(invalid());
    }
    let mut proofs = [local.signature, peer.signature];
    proofs.sort();
    let comparison = hex::encode(Sha256::digest(
        json!(["guard-contact-match/v1", proofs]).to_string(),
    ));
    let route = state
        .networks
        .iter()
        .find(|n| n.network_id == id)
        .and_then(|n| n.membership_routing.as_ref());
    let connected = route
        .and_then(|r| r.context_address(&peer.device))
        .is_some_and(|(_, address)| address == peer.address);
    if !connected {
        routing::append_peer(&mut state, id, &peer.device, &peer.address, grant)?;
    }
    if body["action"] == "review" {
        exact(body, &["action", "network_id", "local", "peer"])?;
        return Ok(json!({"comparison": comparison, "connected":connected}));
    }
    if body["comparison"] != comparison {
        return Err(invalid());
    }
    // Both members must approve the same pair of live cards before either
    // can install a new destination. A preview alone grants no permission.
    let approval = json!(["guard-contact-approval/v1", comparison]).to_string();
    if body["action"] == "confirm" {
        exact(
            body,
            &["action", "network_id", "local", "peer", "comparison"],
        )?;
        let signature = group
            .sign_context_envelope(approval.as_bytes())
            .map_err(|_| invalid())?;
        return Ok(json!({"receipt":encode(&signature)}));
    }
    exact(
        body,
        &[
            "action",
            "network_id",
            "local",
            "peer",
            "comparison",
            "receipt",
        ],
    )?;
    let receipt = body["receipt"]
        .as_str()
        .filter(|s| s.len() == 86)
        .ok_or_else(invalid)?;
    if body["action"] != "finish"
        || !group.verify_peer_signature(
            peer.device.as_bytes(),
            approval.as_bytes(),
            &B64.decode(receipt).map_err(|_| invalid())?,
        )
    {
        return Err(invalid());
    }
    if !connected {
        audit_event(&mut state, "messaging_connected", &peer.device, "confirmed");
        save(home, &state).map_err(|code| failure(500, code))?;
    }
    Ok(json!({"connected": true, "peer": peer.device}))
}
