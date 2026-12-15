//! `ApprovalGate` — resident op that runs the `approval_gate.py` free fns
//! inside the resident under the process grant-table lock.
//!
//! IO op: each method opens `guard_home` state (`approval-gate.json`), resolves
//! TOTP secrets via `TotpSecretStore`, and mutates the resident grant table —
//! none of that crosses the wire; the request carries only `params` +
//! `approval_gate_input` + `approval_gate_grant` + scalar flags.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use guard_contracts::{
    ApprovalGateGrantWireV1, ApprovalGateInputWireV1, ApprovalGateMethodV1, ApprovalGateRequestV1,
    ApprovalGateResultV1, APPROVAL_GATE_REQUEST_SCHEMA, APPROVAL_GATE_RESULT_SCHEMA,
};
use serde_json::{json, Value};

use crate::approval_gate_consumers as consumers;
use crate::approval_gate_enrollment as enrollment;
use crate::approval_gate_grants::{ApprovalGateErrorV1, ApprovalGateGrantV1, ApprovalGateGrants};
use crate::approval_gate_pulse as pulse;
use crate::approval_gate_pulse_enrollment as pulse_enrollment;
use crate::approval_gate_settings as settings;
use crate::approval_gate_state::{epoch, optional_int, optional_string};
use crate::approval_gate_verify::{verify_or_raise_locked, ApprovalGateInputV1};
use crate::totp::TotpSecretStore;

/// `totp_enabled` — `approval_gate_state.py` predicate; private in each arm so
/// re-declared here (2-line body) rather than widened to `pub`.
fn gate_totp_enabled(state: &Value) -> bool {
    state.get("totp_enabled") == Some(&Value::Bool(true))
}

/// `factor_generation` — `approval_gate_state.py` accessor; private in each arm.
fn gate_factor_generation(state: &Value) -> i64 {
    optional_int(state.get("factor_generation"))
        .unwrap_or(0)
        .max(0)
}

/// One-resident grant table — mirrors Python's module-global `_ACTIVE_GRANTS`.
/// `OnceLock` initialises once per resident process; `Mutex` inside
/// `ApprovalGateGrants` supplies the `_APPROVAL_GATE_LOCK` discipline.
static APPROVAL_GATE_GRANTS: OnceLock<ApprovalGateGrants> = OnceLock::new();

pub(crate) fn grants() -> &'static ApprovalGateGrants {
    APPROVAL_GATE_GRANTS.get_or_init(ApprovalGateGrants::new)
}

fn input_from_wire(w: &ApprovalGateInputWireV1) -> ApprovalGateInputV1 {
    ApprovalGateInputV1 {
        password: w.password.clone(),
        new_password: w.new_password.clone(),
        confirm_password: w.confirm_password.clone(),
        totp_code: w.totp_code.clone(),
        use_cooldown: w.use_cooldown,
        revoke_cooldown: w.revoke_cooldown,
        require_fresh_totp: w.require_fresh_totp,
        pulse_request_id: w.pulse_request_id.clone(),
        pulse_agent_key: w.pulse_agent_key.clone(),
        pulse_recovery_code: w.pulse_recovery_code.clone(),
    }
}

pub(crate) fn grant_from_wire(w: &ApprovalGateGrantWireV1) -> ApprovalGateGrantV1 {
    ApprovalGateGrantV1 {
        grant_id: w.grant_id.clone(),
        purpose: w.purpose.clone(),
        issued_at: w.issued_at.clone(),
        expires_at: w.expires_at.clone(),
        action: w.action.clone(),
        scope: w.scope.clone(),
        subject: w.subject.clone(),
        session_nonce: w.session_nonce.clone(),
        factor_set: w.factor_set.clone(),
        strict: w.strict,
        used_cooldown: w.used_cooldown,
        cooldown_expires_at: w.cooldown_expires_at.clone(),
        password_verified: w.password_verified,
        totp_verified: w.totp_verified,
    }
}

/// `ApprovalGateGrant` → the 15-key dict Python consumers expect (field order
/// matches `approval_gate.py` dataclass declaration order).
fn grant_to_value(g: &ApprovalGateGrantV1) -> Value {
    json!({
        "grant_id": g.grant_id,
        "purpose": g.purpose,
        "issued_at": g.issued_at,
        "expires_at": g.expires_at,
        "action": g.action,
        "scope": g.scope,
        "subject": g.subject,
        "session_nonce": g.session_nonce,
        "factor_set": g.factor_set,
        "strict": g.strict,
        "used_cooldown": g.used_cooldown,
        "cooldown_expires_at": g.cooldown_expires_at,
        "password_verified": g.password_verified,
        "totp_verified": g.totp_verified,
    })
}

fn pstr<'a>(params: Option<&'a Value>, key: &str) -> Option<&'a str> {
    params.and_then(|p| p.get(key)).and_then(Value::as_str)
}

fn totp_state_valid(guard_home: &Path, state: &Value) -> bool {
    match optional_string(state.get("totp_secret_id")) {
        Some(id) => TotpSecretStore::new(guard_home).get_secret(&id).is_some(),
        None => false,
    }
}

fn err(code: &str, message: &str, status: u16) -> ApprovalGateErrorV1 {
    ApprovalGateErrorV1 {
        code: code.to_owned(),
        message: message.to_owned(),
        status,
    }
}

fn missing(field: &str) -> ApprovalGateErrorV1 {
    err(
        "native_approval_gate_invalid",
        &format!("Missing required approval-gate field `{field}`."),
        400,
    )
}

pub(crate) fn evaluate_approval_gate_request(
    request: &ApprovalGateRequestV1,
) -> Result<Vec<u8>, String> {
    let request_sha256 = request_digest(request).map_err(str::to_owned)?;
    let _session =
        crate::approval_gate_verify::SessionSignalsScope::enter(&request.session_signals);
    let (status, code, error_status, message, payload) = match evaluate(request) {
        Ok(payload) => ("ok".to_owned(), "ok".to_owned(), None, None, Some(payload)),
        Err(e) => (
            "error".to_owned(),
            e.code,
            Some(e.status),
            Some(e.message),
            None,
        ),
    };
    let result = ApprovalGateResultV1 {
        schema: APPROVAL_GATE_RESULT_SCHEMA.to_owned(),
        request_id: request.request_id.clone(),
        request_sha256,
        status,
        code,
        error_status,
        message,
        payload,
    };
    crate::encode_response(&result)
}

pub(crate) fn request_digest(request: &ApprovalGateRequestV1) -> Result<String, &'static str> {
    let material = serde_json::to_value(request).map_err(|_| "native_approval_gate_invalid")?;
    let mut bytes = Vec::new();
    super::context_digest_json::write_canonical_json_with_limit(&material, &mut bytes, usize::MAX)
        .map_err(|_| "native_approval_gate_invalid")?;
    Ok(format!(
        "sha256:{}",
        guard_policy_snapshot::digest_bytes(&bytes)
    ))
}

fn evaluate(request: &ApprovalGateRequestV1) -> Result<Value, ApprovalGateErrorV1> {
    if request.schema != APPROVAL_GATE_REQUEST_SCHEMA {
        return Err(err(
            "native_approval_gate_schema_mismatch",
            "Approval-gate request schema mismatch.",
            400,
        ));
    }
    let guard_home = PathBuf::from(&request.guard_home);
    let now = request.now.as_deref();
    // A settings change is named by its caller and bound by the resident.
    let settings_scoped =
        crate::approval_gate_settings_binding::is_settings_write(request.purpose.as_deref())
            || matches!(
                request.method,
                ApprovalGateMethodV1::RequireSettingsWrite
                    | ApprovalGateMethodV1::UpdateSettings
                    | ApprovalGateMethodV1::ValidateSettingsUpdate
            );
    let bound = crate::approval_gate_settings_binding::bind(
        &guard_home,
        settings_scoped,
        request.params.as_ref(),
    )?;
    let params = bound.as_ref().or(request.params.as_ref());
    // An absent settings payload is an empty one, not "nothing to check".
    let empty_payload = Value::Object(serde_json::Map::new());
    let input = request.approval_gate_input.as_ref().map(input_from_wire);
    let grant = request.approval_gate_grant.as_ref().map(grant_from_wire);
    let input_ref = input.as_ref();
    let grant_ref = grant.as_ref();
    let grants = grants();

    match request.method {
        ApprovalGateMethodV1::PublicConfig => {
            Ok(settings::public_config_locked(&guard_home, now).to_dict())
        }
        ApprovalGateMethodV1::RecentTotpSatisfied => {
            Ok(json!({"satisfied": settings::recent_totp_satisfied(&guard_home, now)}))
        }
        ApprovalGateMethodV1::Verify => {
            let mut state = crate::approval_gate_state::load_state(&guard_home);
            let g = verify_or_raise_locked(
                &guard_home,
                &mut state,
                grants,
                request.purpose.as_deref().unwrap_or("generic"),
                input_ref,
                request.strict,
                pstr(params, "action"),
                pstr(params, "scope"),
                pstr(params, "subject"),
                pstr(params, "session_nonce"),
                now,
            )?;
            Ok(json!({"grant": grant_to_value(&g)}))
        }
        ApprovalGateMethodV1::ValidateGrant => {
            let state = crate::approval_gate_state::load_state(&guard_home);
            grants.validate(
                &request.guard_home,
                grant_ref,
                grant_ref
                    .map(|g| epoch(Some(g.expires_at.as_str())))
                    .unwrap_or(0.0),
                request.purpose.as_deref(),
                request.strict,
                pstr(params, "action"),
                pstr(params, "scope"),
                pstr(params, "subject"),
                pstr(params, "session_nonce"),
                gate_factor_generation(&state),
                gate_totp_enabled(&state),
                totp_state_valid(&guard_home, &state),
                epoch(now),
            )?;
            Ok(json!({"validated": true}))
        }
        ApprovalGateMethodV1::UpdateSettings => {
            let cfg = settings::update_settings(
                &guard_home,
                grants,
                Some(params.unwrap_or(&empty_payload)),
                grant_ref,
                now,
            )?;
            Ok(cfg.to_dict())
        }
        ApprovalGateMethodV1::ValidateSettingsUpdate => {
            settings::validate_settings_update(
                &guard_home,
                grants,
                Some(params.unwrap_or(&empty_payload)),
                grant_ref,
                now,
            )?;
            Ok(json!({"validated": true}))
        }
        ApprovalGateMethodV1::RevokeCooldown => {
            Ok(settings::revoke_cooldown(&guard_home, now)?.to_dict())
        }
        ApprovalGateMethodV1::UnlockCooldown => {
            let duration = request
                .duration_seconds
                .ok_or_else(|| missing("duration_seconds"))?;
            Ok(settings::unlock_cooldown_locked(&guard_home, duration, input_ref, now)?.to_dict())
        }
        ApprovalGateMethodV1::BeginTotpEnrollment => {
            let label = request.device_label.as_deref().unwrap_or("local-device");
            enrollment::begin_totp_enrollment_locked(&guard_home, grants, input_ref, label, now)
        }
        ApprovalGateMethodV1::ConfirmTotpEnrollment => Ok(
            enrollment::confirm_totp_enrollment_locked(&guard_home, grants, input_ref, now)?
                .to_dict(),
        ),
        ApprovalGateMethodV1::DisableTotp => {
            Ok(enrollment::disable_totp_locked(&guard_home, grants, input_ref, now)?.to_dict())
        }
        ApprovalGateMethodV1::RequireApprovalDecision => {
            let action = pstr(params, "action").ok_or_else(|| missing("action"))?;
            let scope = pstr(params, "scope").ok_or_else(|| missing("scope"))?;
            let g = consumers::require_approval_decision(
                &guard_home,
                grants,
                action,
                scope,
                input_ref,
                grant_ref,
                pstr(params, "subject"),
                pstr(params, "session_nonce"),
                now,
            )?;
            Ok(json!({"grant": g.as_ref().map(grant_to_value)}))
        }
        ApprovalGateMethodV1::RequireHighRisk => {
            let purpose = request
                .purpose
                .as_deref()
                .ok_or_else(|| missing("purpose"))?;
            let g = consumers::require_high_risk(
                &guard_home,
                grants,
                purpose,
                input_ref,
                grant_ref,
                pstr(params, "action"),
                pstr(params, "scope"),
                pstr(params, "subject"),
                pstr(params, "session_nonce"),
                now,
            )?;
            Ok(json!({"grant": g.as_ref().map(grant_to_value)}))
        }
        ApprovalGateMethodV1::RequireExtensionControl => {
            let g = consumers::require_extension_control(
                &guard_home,
                grants,
                input_ref,
                pstr(params, "action").ok_or_else(|| missing("action"))?,
                pstr(params, "subject").ok_or_else(|| missing("subject"))?,
                pstr(params, "session_nonce").ok_or_else(|| missing("session_nonce"))?,
                now,
            )?;
            Ok(json!({"grant": grant_to_value(&g)}))
        }
        ApprovalGateMethodV1::ConsumeExtensionControlGrant => {
            consumers::consume_extension_control_grant(
                &guard_home,
                grants,
                grant_ref.ok_or_else(|| missing("approval_gate_grant"))?,
                pstr(params, "action").ok_or_else(|| missing("action"))?,
                pstr(params, "subject").ok_or_else(|| missing("subject"))?,
                pstr(params, "session_nonce").ok_or_else(|| missing("session_nonce"))?,
                now,
            )?;
            Ok(json!({"consumed": true}))
        }
        ApprovalGateMethodV1::RequireLocalCliTrust => {
            let g = consumers::require_local_cli_trust(
                &guard_home,
                grants,
                input_ref,
                pstr(params, "action").ok_or_else(|| missing("action"))?,
                pstr(params, "subject").ok_or_else(|| missing("subject"))?,
                pstr(params, "session_nonce").ok_or_else(|| missing("session_nonce"))?,
                now,
            )?;
            Ok(json!({"grant": grant_to_value(&g)}))
        }
        ApprovalGateMethodV1::ConsumeLocalCliTrustGrant => {
            consumers::consume_local_cli_trust_grant(
                &guard_home,
                grants,
                grant_ref.ok_or_else(|| missing("approval_gate_grant"))?,
                pstr(params, "action").ok_or_else(|| missing("action"))?,
                pstr(params, "subject").ok_or_else(|| missing("subject"))?,
                pstr(params, "session_nonce").ok_or_else(|| missing("session_nonce"))?,
                now,
            )?;
            Ok(json!({"consumed": true}))
        }
        ApprovalGateMethodV1::RequirePolicyClear => {
            consumers::require_policy_clear(&guard_home, grants, grant_ref, now)?;
            Ok(json!({"ok": true}))
        }
        ApprovalGateMethodV1::RequireSettingsWrite => {
            consumers::require_settings_write(
                &guard_home,
                grants,
                grant_ref,
                pstr(params, "action"),
                pstr(params, "subject"),
                now,
            )?;
            Ok(json!({"ok": true}))
        }
        ApprovalGateMethodV1::RequirePolicyWrite => {
            let action = pstr(params, "action").ok_or_else(|| missing("action"))?;
            let scope = pstr(params, "scope").ok_or_else(|| missing("scope"))?;
            consumers::require_policy_write(&guard_home, grants, action, scope, grant_ref, now)?;
            Ok(json!({"ok": true}))
        }
        ApprovalGateMethodV1::RequireRequestResolution => {
            let action = pstr(params, "action").ok_or_else(|| missing("action"))?;
            let scope = pstr(params, "scope").ok_or_else(|| missing("scope"))?;
            consumers::require_request_resolution(
                &guard_home,
                grants,
                action,
                scope,
                grant_ref,
                now,
            )?;
            Ok(json!({"ok": true}))
        }
        ApprovalGateMethodV1::CreateVerifier => {
            let password = input_ref
                .and_then(|i| i.password.as_deref())
                .or_else(|| pstr(params, "password"))
                .ok_or_else(|| missing("password"))?;
            Ok(settings::create_verifier(password)?)
        }
        ApprovalGateMethodV1::PulseRequest => pulse::pulse_request(
            &guard_home,
            // The same default as `Verify`, so a request and its verify agree.
            request.purpose.as_deref().unwrap_or("generic"),
            request.strict,
            pstr(params, "action"),
            pstr(params, "scope"),
            pstr(params, "subject"),
            pstr(params, "session_nonce"),
            pstr(params, "verdict"),
            &params
                .and_then(|p| p.get("batch_request_ids"))
                .and_then(Value::as_array)
                .map(|ids| {
                    ids.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default(),
            now,
        ),
        ApprovalGateMethodV1::PulsePoll => {
            let request_id = pstr(params, "request_id").ok_or_else(|| missing("request_id"))?;
            pulse::pulse_poll(&guard_home, request_id, now)
        }
        ApprovalGateMethodV1::BeginPulseEnrollment => pulse_enrollment::begin_pulse_enrollment(
            &guard_home,
            input_ref,
            params
                .and_then(|p| p.get("authorize_only"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            pulse_enrollment::requested_min_tier(params.and_then(|p| p.get("min_tier")))?,
            now,
        ),
        ApprovalGateMethodV1::ConfirmPulseEnrollment => pulse_enrollment::confirm_pulse_enrollment(
            &guard_home,
            grants,
            pstr(params, "request_id").ok_or_else(|| missing("request_id"))?,
            params
                .and_then(|p| p.get("cooldown_seconds"))
                .and_then(Value::as_i64)
                .unwrap_or(0),
            now,
        ),
        ApprovalGateMethodV1::DisablePulse => {
            crate::approval_gate_pulse_disable::disable_pulse(&guard_home, grants, grant_ref, now)
        }
        ApprovalGateMethodV1::RecoverPulse => {
            crate::approval_gate_pulse_disable::recover_pulse(&guard_home, grants, input_ref, now)
        }
        ApprovalGateMethodV1::AuditPayload => Ok(json!({"approval_gate": {
            "purpose": request.purpose,
            "satisfied": grant_ref.is_some(),
            "used_cooldown": grant_ref.map(|g| g.used_cooldown).unwrap_or(false),
            "cooldown_expires_at": grant_ref.and_then(|g| g.cooldown_expires_at.clone()),
            "action": pstr(params, "action"),
            "scope": pstr(params, "scope"),
        }})),
    }
}

#[cfg(test)]
#[path = "approval_gate_vector_tests.rs"]
mod vector_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn temp_home(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "approval_gate_op_test_{}_{}_{}",
            std::process::id(),
            tag,
            crate::unique_nanos::unique_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn base_request(method: ApprovalGateMethodV1, home: &Path) -> ApprovalGateRequestV1 {
        ApprovalGateRequestV1 {
            schema: APPROVAL_GATE_REQUEST_SCHEMA.to_owned(),
            request_id: "req-1".to_owned(),
            guard_home: home.to_string_lossy().to_string(),
            method,
            params: None,
            approval_gate_input: None,
            approval_gate_grant: None,
            strict: false,
            purpose: None,
            now: None,
            duration_seconds: None,
            device_label: None,
            session_signals: vec!["sid=test".to_owned()],
        }
    }

    #[cfg(feature = "agent_network_mls")]
    #[test]
    fn network_launch_consumes_only_the_exact_fresh_local_proof() {
        use crate::approval_gate_state::{load_state, write_state};
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let mut state = load_state(home);
        let passphrase = crate::approval_gate_verify::token_urlsafe(24);
        state["enabled"] = json!(true);
        state["verifier"] = settings::create_verifier(&passphrase).unwrap();
        write_state(home, &state, None).unwrap();
        let digest = "a".repeat(64);
        let nonce = "b".repeat(64);
        let mut request = base_request(ApprovalGateMethodV1::RequireHighRisk, home);
        request.purpose = Some("network_launch".into());
        request.params =
            Some(json!({"action":"allow","scope":"once","subject":digest,"session_nonce":nonce}));
        request.approval_gate_input = Some(ApprovalGateInputWireV1 {
            password: Some(passphrase),
            ..Default::default()
        });
        let wire: ApprovalGateGrantWireV1 =
            serde_json::from_value(evaluate(&request).unwrap()["grant"].clone()).unwrap();
        assert!(wire.strict && !wire.used_cooldown);
        let consume = |subject: &str, session: &str| {
            consumers::consume_network_launch(home, &wire, subject, session)
        };
        assert!(consume(&nonce, &nonce).is_err());
        assert!(consume(&digest, &digest).is_err());
        consume(&digest, &nonce).unwrap();
        assert!(consume(&digest, &nonce).is_err());
    }

    /// `public_config` returns the 11-key disabled snapshot for a fresh home.
    #[test]
    fn public_config_round_trip() {
        let home = temp_home("cfg");
        let bytes = evaluate_approval_gate_request(&base_request(
            ApprovalGateMethodV1::PublicConfig,
            &home,
        ))
        .unwrap();
        let r: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(r["status"].as_str().unwrap(), "ok");
        assert_eq!(r["schema"].as_str().unwrap(), APPROVAL_GATE_RESULT_SCHEMA);
        assert_eq!(r["request_id"].as_str().unwrap(), "req-1");
        assert!(!r["payload"]["enabled"].as_bool().unwrap());
        assert!(!r["payload"]["totp_enabled"].as_bool().unwrap());
        let _ = std::fs::remove_dir_all(&home);
    }

    /// `create_verifier` emits the pbkdf2_sha256 dict for a long password.
    #[test]
    fn create_verifier_round_trip() {
        let home = temp_home("ver");
        let mut req = base_request(ApprovalGateMethodV1::CreateVerifier, &home);
        req.approval_gate_input = Some(ApprovalGateInputWireV1 {
            password: Some("correct-horse-battery".to_owned()),
            ..Default::default()
        });
        let r: Value =
            serde_json::from_slice(&evaluate_approval_gate_request(&req).unwrap()).unwrap();
        assert_eq!(r["status"].as_str().unwrap(), "ok");
        assert_eq!(r["payload"]["algorithm"].as_str().unwrap(), "pbkdf2_sha256");
        assert_eq!(r["payload"]["iterations"].as_i64().unwrap(), 310_000);
        assert_eq!(r["payload"]["salt"].as_str().unwrap().len(), 24);
        let _ = std::fs::remove_dir_all(&home);
    }

    /// `create_verifier` with a short password → `approval_gate_weak_password`.
    #[test]
    fn create_verifier_weak_password_errors() {
        let home = temp_home("weak");
        let mut req = base_request(ApprovalGateMethodV1::CreateVerifier, &home);
        req.approval_gate_input = Some(ApprovalGateInputWireV1 {
            password: Some("short".to_owned()),
            ..Default::default()
        });
        let r: Value =
            serde_json::from_slice(&evaluate_approval_gate_request(&req).unwrap()).unwrap();
        assert_eq!(r["status"].as_str().unwrap(), "error");
        assert_eq!(r["code"].as_str().unwrap(), "approval_gate_weak_password");
        assert_eq!(r["error_status"].as_i64().unwrap(), 403);
        let _ = std::fs::remove_dir_all(&home);
    }

    /// `validate_grant` on an unknown grant id → `approval_gate_required` (the
    /// grant isn't in the table — fail-closed, not a panic).
    #[test]
    fn validate_unknown_grant_errors() {
        let home = temp_home("vg");
        let mut req = base_request(ApprovalGateMethodV1::ValidateGrant, &home);
        req.strict = true;
        req.purpose = Some("settings_write".to_owned());
        req.approval_gate_grant = Some(ApprovalGateGrantWireV1 {
            grant_id: "missing".to_owned(),
            purpose: "settings_write".to_owned(),
            issued_at: "2026-10-02T00:00:00+00:00".to_owned(),
            expires_at: "2099-10-02T00:00:00+00:00".to_owned(),
            action: "".to_owned(),
            scope: "local".to_owned(),
            subject: "".to_owned(),
            session_nonce: "".to_owned(),
            factor_set: vec!["password".to_owned()],
            strict: true,
            used_cooldown: false,
            cooldown_expires_at: None,
            password_verified: true,
            totp_verified: false,
        });
        let r: Value =
            serde_json::from_slice(&evaluate_approval_gate_request(&req).unwrap()).unwrap();
        assert_eq!(r["status"].as_str().unwrap(), "error");
        assert_eq!(r["code"].as_str().unwrap(), "approval_gate_required");
        let _ = std::fs::remove_dir_all(&home);
    }

    /// `audit_payload` echoes purpose + grant presence in the nested envelope.
    #[test]
    fn audit_payload_wraps_gate_block() {
        let home = temp_home("audit");
        let mut req = base_request(ApprovalGateMethodV1::AuditPayload, &home);
        req.purpose = Some("policy_write".to_owned());
        let r: Value =
            serde_json::from_slice(&evaluate_approval_gate_request(&req).unwrap()).unwrap();
        assert_eq!(r["status"].as_str().unwrap(), "ok");
        let gate = &r["payload"]["approval_gate"];
        assert_eq!(gate["purpose"].as_str().unwrap(), "policy_write");
        assert!(!gate["satisfied"].as_bool().unwrap());
        assert!(!gate["used_cooldown"].as_bool().unwrap());
        let _ = std::fs::remove_dir_all(&home);
    }

    /// Schema mismatch → `native_approval_gate_schema_mismatch` error envelope.
    #[test]
    fn schema_mismatch_rejects() {
        let home = temp_home("schema");
        let mut req = base_request(ApprovalGateMethodV1::PublicConfig, &home);
        req.schema = "wrong".to_owned();
        let r: Value =
            serde_json::from_slice(&evaluate_approval_gate_request(&req).unwrap()).unwrap();
        assert_eq!(r["status"].as_str().unwrap(), "error");
        assert_eq!(
            r["code"].as_str().unwrap(),
            "native_approval_gate_schema_mismatch"
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    /// Missing a required `params` field (RequirePolicyWrite needs action+scope)
    /// → `native_approval_gate_invalid`, not a panic.
    #[test]
    fn missing_param_errors() {
        let home = temp_home("mp");
        let mut req = base_request(ApprovalGateMethodV1::RequirePolicyWrite, &home);
        req.params = Some(json!({"scope": "local"})); // no action
        let r: Value =
            serde_json::from_slice(&evaluate_approval_gate_request(&req).unwrap()).unwrap();
        assert_eq!(r["status"].as_str().unwrap(), "error");
        assert_eq!(r["code"].as_str().unwrap(), "native_approval_gate_invalid");
        let _ = std::fs::remove_dir_all(&home);
    }
}
