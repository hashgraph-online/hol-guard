use super::*;
use crate::agent_network_local::context::apply_relay_context;
use crate::agent_network_local::core::{load, save};
use crate::agent_network_local::mls_lifecycle::apply_relay_membership;
use guard_command::agent_network_transport::{
    CONTEXT_CONVERSATION_ID, MEMBERSHIP_CONVERSATION_ID, MEMBERSHIP_INBOX_LIMIT,
};

mod pages;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum InboxLane {
    Membership,
    Context,
}

impl InboxLane {
    fn conversation_id(self) -> &'static str {
        match self {
            Self::Membership => MEMBERSHIP_CONVERSATION_ID,
            Self::Context => CONTEXT_CONVERSATION_ID,
        }
    }

    fn verifies(self, envelope: &AgentNetworkCiphertextEnvelopeV1, receipt: &Value) -> bool {
        match self {
            Self::Membership => {
                receipt.get("mls_epoch").and_then(Value::as_u64) == Some(envelope.epoch)
            }
            Self::Context => {
                receipt.get("message_id").and_then(Value::as_str)
                    == Some(envelope.message_id.as_str())
            }
        }
    }
}

#[derive(Deserialize)]
struct Inbox {
    items: Vec<InboxItem>,
    ciphertext: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InboxItem {
    message_id: String,
    same_owner_sender: Option<String>,
    envelope: AgentNetworkCiphertextEnvelopeV1,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Acknowledgment {
    message_id: String,
    acknowledged: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DisplayReceipt {
    message_id: String,
    state: String,
    ciphertext: bool,
}

fn select_context_displays(state: &mut State, runtime_id: &str) -> Vec<String> {
    if state.recovery.required {
        return Vec::new();
    }
    let admitted = state
        .context_proposals
        .iter_mut()
        .filter(|proposal| {
            proposal.state == "admitted"
                && proposal.cigar_scope_id.is_some()
                && proposal.verified_source.is_some()
        })
        .filter_map(|proposal| proposal.relay_receipt.as_mut());
    let retired = state
        .context_receipts
        .iter_mut()
        .filter_map(|receipt| receipt.relay_receipt.as_mut());
    let mut pending: Vec<_> = admitted
        .chain(retired)
        .filter(|receipt| {
            !receipt.displayed
                && receipt.runtime_id == runtime_id
                && is_uuid(&receipt.message_id)
                && not_expired(&receipt.expires_at)
        })
        .collect();
    pending.sort_by_key(|receipt| receipt.last_attempt_sequence);
    let next_sequence = pending
        .last()
        .map_or(1, |receipt| receipt.last_attempt_sequence.saturating_add(1));
    pending
        .into_iter()
        .take(MEMBERSHIP_INBOX_LIMIT)
        .map(|receipt| {
            receipt.last_attempt_sequence = next_sequence;
            receipt.message_id.clone()
        })
        .collect()
}

fn report_context_displays(home: &Path, runtime_id: &str, mut send: impl FnMut(&str) -> bool) {
    let Ok(lock) = NETWORK_STATE_LOCK.lock() else {
        return;
    };
    let mut state = load(home);
    let pending = select_context_displays(&mut state, runtime_id);
    if pending.is_empty() || save(home, &state).is_err() {
        return;
    }
    drop(lock);
    let displayed: Vec<_> = pending
        .into_iter()
        .filter(|message_id| send(message_id))
        .collect();
    if displayed.is_empty() {
        return;
    }
    let Ok(_lock) = NETWORK_STATE_LOCK.lock() else {
        return;
    };
    let mut state = load(home);
    if state.recovery.required {
        return;
    }
    let confirmed = |receipt: &ContextRelayReceipt| {
        receipt.runtime_id == runtime_id && displayed.contains(&receipt.message_id)
    };
    for receipt in state
        .context_proposals
        .iter_mut()
        .filter_map(|proposal| proposal.relay_receipt.as_mut())
    {
        if confirmed(receipt) {
            receipt.displayed = true;
        }
    }
    for retired in &mut state.context_receipts {
        if retired.relay_receipt.as_ref().is_some_and(confirmed) {
            retired.relay_receipt = None;
        }
    }
    let _ = save(home, &state);
}

fn read_inbox(raw: &[u8]) -> Result<Inbox, (u16, Value)> {
    serde_json::from_slice(raw)
        .ok()
        .filter(|inbox: &Inbox| inbox.ciphertext && inbox.items.len() <= MEMBERSHIP_INBOX_LIMIT)
        .ok_or_else(|| (502, json!({"error":"broker_membership_inbox_invalid"})))
}

pub(super) fn preview(home: &Path, body: &Value, pins: Option<(&str, &str)>) -> Reply {
    use membership_outbox::direct_invite;
    gate(home)?;
    let (request, address) = direct_invite::preview_request(body)?;
    let current = |state: &State| {
        preferred_addressed_grant(home, state)
            .filter(|g| !state.recovery.required && g.relay_uaid.as_deref() == Some(address))
            .ok_or_else(|| (409, json!({"error":"network_membership_route_changed"})))
    };
    let read_state = || {
        let _lock = NETWORK_STATE_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        load(home)
    };
    let grant = current(&read_state())?;
    if let Some((network, fingerprint)) = pins {
        let state = read_state();
        if let Some(existing) = state.networks.iter().find(|n| n.network_id == network) {
            if existing.owner_fingerprint_sha256.as_deref() != Some(fingerprint)
                || !super::super::mls_lifecycle::active_member(&state, network)
                || current(&state)?.grant_id != grant.grant_id
            {
                return Err((409, json!({"error":"network_membership_unavailable"})));
            }
            return Ok(json!({"state":"joined","network_id":network}));
        }
    }
    pages::fetch(home, &grant, InboxLane::Membership, true, |inbox| {
        gate(home)?;
        let state = read_state();
        if current(&state)?.grant_id != grant.grant_id {
            return Err((409, json!({"error":"network_membership_route_changed"})));
        }
        let member = crate::agent_network_local::mls_lifecycle::pending_member(&state)?;
        let device = &state.device_key_id;
        let invite = inbox
            .items
            .iter()
            .filter(|item| item.message_id == item.envelope.message_id && is_uuid(&item.message_id))
            .find_map(|item| {
                direct_invite::preview(&member, device, &request, address, &item.envelope).filter(
                    |invite| {
                        pins.is_none_or(|(network, fingerprint)| {
                            invite["network_id"] == network
                                && invite["owner_fingerprint_sha256"] == fingerprint
                        })
                    },
                )
            });
        Ok(json!({"invite":invite, "more":inbox.items.len() == MEMBERSHIP_INBOX_LIMIT}))
    })
}

pub(crate) fn preview_invite(home: &Path, body: &Value) -> (u16, Value) {
    preview(home, body, None).map_or_else(|answer| answer, |reply| (200, reply))
}

fn process_batch(
    inbox: Inbox,
    lane: InboxLane,
    mut apply: impl FnMut(&InboxItem) -> (u16, Value),
    mut acknowledge: impl FnMut(&str, &Value) -> Result<(), (u16, Value)>,
) -> Reply {
    let mut items = inbox.items;
    items.sort_by(|a, b| {
        (&a.envelope.network_id, a.envelope.epoch).cmp(&(&b.envelope.network_id, b.envelope.epoch))
    });
    let mut acknowledged = 0;
    let mut deferred = 0;
    for item in items {
        if item.message_id != item.envelope.message_id
            || !is_uuid(&item.message_id)
            || item.envelope.conversation_id.as_deref() != Some(lane.conversation_id())
        {
            deferred += 1;
            continue;
        }
        let (status, receipt) = apply(&item);
        if status >= 500 {
            return Err((status, receipt));
        }
        if status != 202 || !lane.verifies(&item.envelope, &receipt) {
            deferred += 1;
            continue;
        }
        let acknowledgment = match (lane, receipt.get("peer_signature").and_then(Value::as_str)) {
            (InboxLane::Membership, _) => json!({}),
            (InboxLane::Context, Some(proof)) => json!({"decrypted":true,"peer_signature":proof}),
            (InboxLane::Context, None) => json!({"decrypted":true}),
        };
        acknowledge(&item.message_id, &acknowledgment)?;
        acknowledged += 1;
    }
    Ok(json!({"acknowledged":acknowledged,"deferred":deferred}))
}

pub(super) fn poll(home: &Path, body: &Value, lane: InboxLane) -> Reply {
    gate(home)?;
    let grant = load_grant(home, body)?;
    let token = &grant.token;
    let outcome = pages::fetch(home, &grant, lane, false, |inbox| {
        process_batch(
            inbox,
            lane,
            |item| match lane {
                InboxLane::Membership => apply_relay_membership(home, &item.envelope),
                InboxLane::Context => apply_relay_context(
                    home,
                    &item.envelope,
                    &grant.runtime_id,
                    item.same_owner_sender.as_deref(),
                ),
            },
            |message_id, acknowledgment| {
                gate(home)?;
                let raw = exchange(
                    home,
                    BrokerOperation::Acknowledge { token, message_id },
                    acknowledgment,
                )?;
                serde_json::from_slice::<Acknowledgment>(&raw)
                    .is_ok_and(|receipt| receipt.acknowledged && receipt.message_id == message_id)
                    .then_some(())
                    .ok_or_else(|| (502, json!({"error":"broker_membership_ack_invalid"})))
            },
        )
    });
    if matches!(lane, InboxLane::Context) {
        report_context_displays(home, &grant.runtime_id, |message_id| {
            let Ok(raw) = exchange(
                home,
                BrokerOperation::ContextDisplayed { token, message_id },
                &json!({}),
            ) else {
                return false;
            };
            serde_json::from_slice::<DisplayReceipt>(&raw).is_ok_and(|receipt| {
                receipt.ciphertext
                    && receipt.message_id == message_id
                    && matches!(receipt.state.as_str(), "displayed" | "acknowledged")
            })
        });
    }
    outcome
}

pub(crate) fn broker_membership_poll(home: &Path, body: &Value) -> (u16, Value) {
    poll(home, body, InboxLane::Membership)
        .map(|body| (200, body))
        .unwrap_or_else(|error| error)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn item(id: &str, epoch: u64, conversation_id: Option<&str>) -> Value {
        json! ({
                "messageId":id,
                "envelope": {
                    "message_id":id,"network_id":"network-receive","conversation_id":conversation_id,
                    "epoch":epoch,"schema_version":"hol-agent-network-envelope/v1",
                    "protocol_version":"hol-agent-network/1","sender_key_id":"owner",
                    "recipient_key_id":"recipient","nonce":"AAAAAAAAAAAAAAAA","ciphertext":"AAAA",
                    "aad_sha256":"0".repeat(64),"idempotency_key":id,"created_at":"",
                    "expires_at":"","signature":"AAAAAAAAAAAAAAAA"
                }
        })
    }

    #[test]
    fn inbox_acknowledges_only_durably_applied_membership_in_epoch_order() {
        let epoch_two = "d39f63fe-9381-48e8-baea-df4f38b432a2";
        let epoch_three = "8cc078ef-73e5-4777-b11c-7e10b704b1c3";
        let epoch_four = "215918ab-d4c4-431a-a90a-82f924693144";
        let raw = serde_json::to_vec(&json!({
            "ciphertext":true,
            "items":[item(epoch_four, 4, Some(MEMBERSHIP_CONVERSATION_ID)),
                     item(epoch_three, 3, Some(MEMBERSHIP_CONVERSATION_ID)),
                     item(epoch_two, 2, Some(MEMBERSHIP_CONVERSATION_ID)),
                     item("02e6c068-e9a4-4d2a-8de9-f095741c88b5", 1, None)]
        }))
        .unwrap();
        let mut applied = Vec::new();
        let mut acknowledged = Vec::new();
        let result = process_batch(
            read_inbox(&raw).unwrap(),
            InboxLane::Membership,
            |item| {
                let envelope = &item.envelope;
                applied.push(envelope.epoch);
                match envelope.epoch {
                    2 => (202, json!({"mls_epoch":2})),
                    3 => (202, json!({"mls_epoch":2})),
                    _ => (409, json!({"error":"network_mls_commit_rejected"})),
                }
            },
            |id, acknowledgment| {
                assert_eq!(acknowledgment, &json!({}));
                acknowledged.push(id.to_string());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(applied, [2, 3, 4]);
        assert_eq!(acknowledged, [epoch_two]);
        assert_eq!(result, json!({"acknowledged":1,"deferred":3}));
    }

    #[test]
    fn agent_network_ack_carries_decryption_only_after_the_exact_context_is_durable() {
        let durable = "d39f63fe-9381-48e8-baea-df4f38b432a2";
        let mismatched = "8cc078ef-73e5-4777-b11c-7e10b704b1c3";
        let rejected = "215918ab-d4c4-431a-a90a-82f924693144";
        let raw = serde_json::to_vec(&json!({
            "ciphertext":true,
            "items":[item(durable, 2, Some(CONTEXT_CONVERSATION_ID)),
                     item(mismatched, 3, Some(CONTEXT_CONVERSATION_ID)),
                     item(rejected, 4, Some(CONTEXT_CONVERSATION_ID))]
        }))
        .unwrap();
        let mut acknowledged = Vec::new();
        let result = process_batch(
            read_inbox(&raw).unwrap(),
            InboxLane::Context,
            |item| match item.envelope.epoch {
                2 => (
                    202,
                    json!({"message_id":durable,"peer_signature":"receipt"}),
                ),
                3 => (202, json!({"message_id":rejected})),
                _ => (403, json!({"error":"network_mls_context_unverified"})),
            },
            |id, acknowledgment| {
                acknowledged.push((id.to_owned(), acknowledgment.clone()));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            acknowledged,
            [(
                durable.to_owned(),
                json!({"decrypted":true,"peer_signature":"receipt"})
            )]
        );
        assert_eq!(result, json!({"acknowledged":1,"deferred":2}));
    }

    #[test]
    fn agent_network_display_receipt_retries_only_after_scoped_admission() {
        let home = tempfile::tempdir().unwrap();
        let runtime = "368d96d2-ae26-44f9-a97d-18948313609d";
        let message = "d39f63fe-9381-48e8-baea-df4f38b432a2";
        let mut state = load(home.path());
        let package = serde_json::from_value(json!({
            "schema_version":guard_contracts::AGENT_NETWORK_CONTEXT_PACKAGE_SCHEMA_V1,
            "package_id":"display-approval", "source_digest":"a".repeat(64), "revision":1,
            "disclosure_class":"summary", "expires_at":"2099-01-01T00:00:00Z",
            "ciphertext":"AAAA", "provenance_signature":"AAAAAAAAAAAAAAAA"
        }))
        .unwrap();
        let source = VerifiedContextSource {
            network_id: "display-network".into(),
            sender_key_id: "display-peer".into(),
            ciphertext_digest: "a".repeat(64),
            relay_envelope_digest: Some("b".repeat(64)),
        };
        let (status, _, _) =
            crate::agent_network_local::context::record_context(&mut state, package, Some(source));
        assert_eq!(status, 202);
        let proposal = &mut state.context_proposals[0];
        proposal.relay_receipt = Some(ContextRelayReceipt {
            same_owner_sender: None,
            received_epoch: None,
            runtime_id: runtime.into(),
            message_id: message.into(),
            expires_at: "2099-01-01T00:00:00Z".into(),
            last_attempt_sequence: 0,
            displayed: false,
        });
        save(home.path(), &state).unwrap();
        report_context_displays(home.path(), runtime, |_| {
            panic!("quarantined context must not be marked displayed")
        });
        state.context_proposals[0].state = "admitted".into();
        state.context_proposals[0].cigar_scope_id = Some("approved-workspace".into());
        save(home.path(), &state).unwrap();
        report_context_displays(home.path(), "different-runtime", |_| {
            panic!("wrong runtime must not report the receipt")
        });
        let mut tried = Vec::new();
        report_context_displays(home.path(), runtime, |id| {
            tried.push(id.to_owned());
            false
        });
        let mut state = load(home.path());
        assert!(
            !state.context_proposals[0]
                .relay_receipt
                .as_ref()
                .unwrap()
                .displayed
        );
        state.context_proposals[0].package.expires_at = "2000-01-01T00:00:00Z".into();
        assert!(crate::agent_network_local::context::retire_expired_context(
            &mut state,
            chrono::Utc::now()
        ));
        assert!(state.context_proposals.is_empty());
        assert_eq!(
            state.context_receipts[0]
                .relay_receipt
                .as_ref()
                .unwrap()
                .message_id,
            message
        );
        let retry_template = state.context_receipts[0].clone();
        save(home.path(), &state).unwrap();
        report_context_displays(home.path(), runtime, |id| {
            tried.push(id.to_owned());
            true
        });
        assert!(load(home.path()).context_receipts[0]
            .relay_receipt
            .is_none());
        report_context_displays(home.path(), runtime, |_| {
            panic!("successful display receipt is already durable")
        });
        assert_eq!(tried, [message, message]);

        let mut state = load(home.path());
        let messages: Vec<_> = (0..=MEMBERSHIP_INBOX_LIMIT)
            .map(|index| format!("00000000-0000-4000-8000-{index:012x}"))
            .collect();
        state.context_receipts = messages
            .iter()
            .map(|message_id| {
                let mut retired = retry_template.clone();
                let receipt = retired.relay_receipt.as_mut().unwrap();
                receipt.message_id = message_id.clone();
                receipt.last_attempt_sequence = 0;
                retired
            })
            .collect();
        save(home.path(), &state).unwrap();
        let mut first = Vec::new();
        report_context_displays(home.path(), runtime, |id| {
            first.push(id.to_owned());
            false
        });
        assert_eq!(first.as_slice(), &messages[..MEMBERSHIP_INBOX_LIMIT]);
        let mut next = Vec::new();
        report_context_displays(home.path(), runtime, |id| {
            next.push(id.to_owned());
            false
        });
        assert_eq!(next.len(), MEMBERSHIP_INBOX_LIMIT);
        assert_eq!(next.first(), messages.last());
    }
}
