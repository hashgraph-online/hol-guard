//! Owner-confirmed runtime registration and scoped relay setup.
use super::*;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RuntimeRegistration {
    runtime_id: String,
    uaid: Option<String>,
    registration: String,
    #[serde(default)]
    awaiting_credits: bool,
}

fn registration_view(raw: &[u8], expected_runtime: Option<&str>) -> Reply {
    let runtime: RuntimeRegistration = serde_json::from_slice(raw)
        .ok()
        .filter(|runtime: &RuntimeRegistration| {
            is_uuid(&runtime.runtime_id)
                && expected_runtime.is_none_or(|expected| runtime.runtime_id == expected)
                && match runtime.registration.as_str() {
                    "pending" => runtime.uaid.is_none(),
                    "failed" => runtime.uaid.is_none() && !runtime.awaiting_credits,
                    "registered" => {
                        !runtime.awaiting_credits
                            && runtime
                                .uaid
                                .as_deref()
                                .is_some_and(membership_outbox::valid_recipient_uaid)
                    }
                    _ => false,
                }
        })
        .ok_or_else(|| (502, json!({"error":"broker_runtime_invalid"})))?;
    Ok(
        json!({"runtime_id":runtime.runtime_id,"uaid":runtime.uaid,"registration":runtime.registration,
        "awaiting_credits":runtime.awaiting_credits}),
    )
}

pub(super) fn enroll_runtime(home: &Path, body: &Value) -> Reply {
    gate(home)?;
    exact(
        body,
        &[
            "intent_id",
            "display_name",
            "declared_provider",
            "quote_id",
            "accepted_fee_credits",
        ],
    )?;
    let invalid = || (400, json!({"error":"enrollment_confirmation_invalid"}));
    let quote = body
        .get("quote_id")
        .and_then(Value::as_str)
        .filter(|quote| is_uuid(quote))
        .ok_or_else(invalid)?;
    let fee = body
        .get("accepted_fee_credits")
        .and_then(Value::as_u64)
        .filter(|fee| *fee <= i32::MAX as u64)
        .ok_or_else(invalid)?;
    let (display_name, provider) = registration_identity(body)?;
    let access = Owner::resolve(home)?;
    let intent = Intent::load(home, body, &access)?;
    let confirmation = json!({"quoteId":quote,"acceptedFeeCredits":fee,"displayName":display_name,"declaredProvider":provider});
    let raw = if intent.reconcile_only(quote, fee, display_name, &provider)? {
        // Never put charge fields at the top level of a read-only request.
        let answer = access.request(home, Action::Register, &json!({"reconcile":confirmation}))?;
        if serde_json::from_slice::<Value>(&answer)
            .is_ok_and(|value| value == json!({"registration":"unspent","quoteId":quote}))
        {
            intent.retire_unspent(home)?;
            return Err((409, json!({"error":"network_quote_unspent"})));
        }
        answer
    } else {
        access.request_checked(home, Action::Register, &confirmation, || {
            intent
                .confirm(home, quote, fee, display_name, &provider)
                .map(Some)
        })?
    };
    let response = registration_view(&raw, None)?;
    let id = response["runtime_id"].as_str().ok_or_else(invalid)?;
    intent.attach(home, id)?;
    if response["registration"] == "failed" {
        intent.finish(home, id)?;
    }
    Ok(response)
}

pub(super) fn enrollment_status(home: &Path, body: &Value) -> Reply {
    gate(home)?;
    // Old receipts have no local intent. Only allow a read using the current
    // owner's proof. The Broker checks runtime ownership before returning status.
    if body.get("legacy_runtime_id").is_some() {
        exact(body, &["legacy_runtime_id"])?;
        let id = body["legacy_runtime_id"]
            .as_str()
            .filter(|id| is_uuid(id))
            .ok_or_else(|| (400, json!({"error":"invalid_runtime_id"})))?;
        let access = Owner::resolve(home)?;
        let raw = access.request(home, Action::Status(id), &json!({}))?;
        return registration_view(&raw, Some(id));
    }
    exact(body, &["intent_id", "runtime_id"])?;
    let Some(id) = body
        .get("runtime_id")
        .and_then(Value::as_str)
        .filter(|id| is_uuid(id))
    else {
        return Err((400, json!({"error":"invalid_runtime_id"})));
    };
    let access = Owner::resolve(home)?;
    let intent = Intent::load(home, body, &access)?;
    intent.check_runtime(id)?;
    let raw = access.request(home, Action::Status(id), &json!({}))?;
    let response = registration_view(&raw, Some(id))?;
    if response["registration"] == "failed" {
        intent.finish(home, id)?;
    }
    Ok(response)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PendingPair {
    grant_id: String,
    pairing_code: String,
    expires_at: String,
}

impl Drop for PendingPair {
    fn drop(&mut self) {
        self.pairing_code.zeroize();
    }
}

// Private messaging has no registration receipt or billing intent. Keep the
// Cluster and device reference local, and recheck both before saving the grant.
pub(super) fn private_inbox(home: &Path, body: &Value, owner: &Owner, payload: &Value) -> Reply {
    gate(home)?;
    let invalid = || (502, json!({"error":"broker_pairing_invalid"}));
    let changed = || (409, json!({"error":"network_selection_changed"}));
    let joining = body["action"] == "join_inbox";
    let target = if joining {
        let device = body["device_key_id"].as_str().ok_or_else(changed)?;
        let _lock = NETWORK_STATE_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if owner.recipient_profile().is_none() {
            check_join_device(home, device)?;
        }
        PairTarget::Join(device)
    } else {
        let network = body["network_id"].as_str().ok_or_else(changed)?;
        let reference = body["agent_ref"]
            .as_str()
            .filter(|id| id.starts_with("device:"))
            .ok_or_else(changed)?;
        Intent::select(home, body, owner)?;
        PairTarget::Device { network, reference }
    };
    let raw = owner.request(home, Action::Pair, payload)?;
    owner.verify(home)?;
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Inbox {
        runtime_id: String,
        #[serde(flatten)]
        pair: PendingPair,
    }
    let Inbox { runtime_id, pair } = serde_json::from_slice(&raw).map_err(|_| invalid())?;
    if !is_uuid(&runtime_id) || !is_uuid(&pair.grant_id) || !not_expired(&pair.expires_at) {
        return Err(invalid());
    }
    // Before joining there is no network yet. Recover only the pending
    // device's address for the runtime just confirmed by the invited profile.
    if let (PairTarget::Join(device), Some(_)) = (&target, owner.recipient_profile()) {
        let _lock = NETWORK_STATE_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = core::load(home);
        if state.recovery.required || state.device_key_id != *device {
            return Err(changed());
        }
        mls_lifecycle::pending_member(&state)?;
        if let Some(saved) = preferred_addressed_grant(home, &state) {
            if saved.runtime_id != runtime_id
                || saved.relay_uaid.as_deref()
                    != Some(format!("uaid:cluster:{runtime_id}").as_str())
            {
                return Err(changed());
            }
            return Ok(json!({"state":"paired","relay_uaid":saved.relay_uaid}));
        }
    }
    let paired = complete_pairing(
        home,
        &pair.pairing_code,
        Some((&runtime_id, &pair.grant_id, owner, target)),
    )?;
    if joining {
        return Ok(json!({"state":"paired","relay_uaid":paired["relay_uaid"]}));
    }
    Ok(json!({"state":"paired"}))
}

pub(super) fn pair_enrollment(home: &Path, body: &Value) -> Reply {
    gate(home)?;
    if body.get("agent_ref").is_some() {
        exact(body, &["intent_id", "runtime_id", "agent_ref"])?;
    } else {
        exact(body, &["intent_id", "runtime_id"])?;
    }
    let Some(runtime_id) = body
        .get("runtime_id")
        .and_then(Value::as_str)
        .filter(|id| is_uuid(id))
    else {
        return Err((400, json!({"error":"invalid_runtime_id"})));
    };
    let access = Owner::resolve(home)?;
    let mut intent = Intent::load(home, body, &access)?;
    intent.check_runtime(runtime_id)?;
    if intent.repair_connection(home)? {
        let generation = owner_access::generation(home)?;
        access.verify(home)?;
        let _config = crate::guard_config_update::io::WriteLock::acquire(home)
            .map_err(|_| (409, json!({"error":"network_state_busy"})))?;
        let _state_lock = NETWORK_STATE_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        gate(home)?;
        owner_access::check_generation(home, generation)?;
        intent.verify_pair_locked(home, runtime_id)?;
        let grant = load_grant(home, &json!({"runtime_id":runtime_id}))?;
        // Only an explicit reconnect changes the preferred profile. Status reads
        // also repair the journal and must leave the selected profile alone.
        relay_worker::record_membership_runtime(home, runtime_id)?;
        return Ok(json!({"state":"paired","runtime_id":runtime_id,"relay_uaid":grant.relay_uaid}));
    }
    intent.prepare_pair(home, runtime_id, body)?;
    let raw = access.request(home, Action::Pair, &json!({"runtimeId":runtime_id}))?;
    let pending: PendingPair = serde_json::from_slice(&raw)
        .ok()
        .filter(|pair: &PendingPair| is_uuid(&pair.grant_id) && not_expired(&pair.expires_at))
        .ok_or_else(|| (502, json!({"error":"broker_pairing_invalid"})))?;
    let mut paired = complete_pairing(
        home,
        &pending.pairing_code,
        Some((
            runtime_id,
            &pending.grant_id,
            &access,
            PairTarget::Enrollment(&intent),
        )),
    )?;
    // A housekeeping write failure cannot undo an already stored credential.
    if intent.finish(home, runtime_id).is_err() {
        paired["journal_pending"] = json!(true);
    }
    Ok(paired)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enrollment_status_binds_the_runtime_and_preserves_the_full_registry_identity() {
        let id = "68294d43-217b-4e5b-8fac-1ef6759653a8";
        let uaid = "uaid:aid:example;uid=example;registry=hol;proto=a2a;nativeId=runtime%3Afixture";
        let registered = json!({"runtimeId":id,"registration":"registered","uaid":uaid});
        assert_eq!(
            registration_view(registered.to_string().as_bytes(), Some(id)).unwrap()["uaid"],
            uaid
        );
        assert!(registration_view(registered.to_string().as_bytes(), Some("different")).is_err());
        let invalid = json!({"runtimeId":id,"registration":"pending","uaid":uaid});
        assert!(registration_view(invalid.to_string().as_bytes(), None).is_err());
    }
}
