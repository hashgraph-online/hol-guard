//! `GET /v1/network/status`, answered as `build_network_status` answers it
//! for the daemon: the default platform profiles, the host's `sys.platform`,
//! and the supervisor's health. The daemon's supervisor never receives a
//! backend advertisement, so its health is always the unavailable phase.
//! Also `GET /v1/runtime/containment-health`, which the resident's own probe
//! answers.

use guard_command::protection_health_facts::CONTAINMENT_CHECK_IDS;
use serde_json::{json, Map, Value};

use super::ReadConfig;

/// `sys.platform` for this build, or `None` where Python would name a
/// platform this edge does not know how to spell.
fn python_platform() -> Option<&'static str> {
    match std::env::consts::OS {
        "macos" => Some("darwin"),
        "linux" => Some("linux"),
        "windows" => Some("win32"),
        _ => None,
    }
}

/// `default_platform_profiles()`.
fn default_profiles() -> Value {
    let profile = |backend_id: &str,
                   platform: &str,
                   maximum_grade: &str,
                   requires_privilege: bool,
                   reason_code: &str| {
        json!({
            "backend_id": backend_id,
            "platform": platform,
            "maximum_grade": maximum_grade,
            "production_ready": false,
            "requires_privilege": requires_privilege,
            "reason_code": reason_code,
        })
    };
    json!([
        profile(
            "linux.oci-proxy",
            "linux",
            "proxy-only",
            true,
            "alpha-not-validated"
        ),
        profile(
            "macos.observe",
            "macos",
            "observe",
            false,
            "feasibility-pending"
        ),
        profile(
            "windows.observe",
            "windows",
            "observe",
            false,
            "feasibility-pending"
        ),
        profile(
            "kubernetes.network-policy",
            "kubernetes",
            "deny-all",
            true,
            "provider-pending"
        ),
    ])
}

/// The supervisor's health: no backend advertisement, so the unavailable phase.
pub(in crate::daemon_edge) fn supervisor_health() -> Value {
    json!({
        "phase": "unavailable",
        "backend_id": null,
        "backend_digest": null,
        "effective_grade": "unavailable",
        "healthy_until_epoch_ms": null,
        "retry_attempt": 0,
        "next_retry_seconds": 0.0,
        "permits_enforcement": false,
        "independently_observed": false,
    })
}

/// The status body, or `None` to leave the route to the daemon.
pub(in crate::daemon_edge) fn status() -> Option<(u16, Value)> {
    let request = json!({
        "platform": python_platform()?,
        "profiles": default_profiles(),
        "explicit": false,
        "host_only": false,
        "supervisor": supervisor_health(),
        "legacy_domain_policy": null,
    });
    crate::network_status_build::dispatch(&request)
        .ok()
        .map(|body| (200, body))
}

/// `GET /v1/runtime/containment-health`: a fresh probe bound to the daemon's
/// fingerprint, or `null` when the probe cannot run, as the daemon writes a
/// failed probe. Left to the daemon until its handshake names a fingerprint.
pub(in crate::daemon_edge) fn containment_health(config: &ReadConfig) -> Option<(u16, Value)> {
    #[cfg(unix)]
    {
        if !cfg!(any(target_os = "macos", target_os = "linux")) {
            return None;
        }
        let fingerprint = config.daemon_fingerprint.as_deref()?;
        let evidence = guard_command::contained_runner::containment_health_evidence(fingerprint)
            .unwrap_or(Value::Null);
        Some((200, json!({ "containment_health": evidence })))
    }
    #[cfg(not(unix))]
    {
        // Containment runs only on macOS and Linux.
        let _ = config.daemon_fingerprint.as_deref();
        None
    }
}

/// Confirm containment with the same live probe and evidence rules as the
/// health report. Daemons launched without a fingerprint retain the library
/// fallback so it can recover the runtime identity.
pub(in crate::daemon_edge) fn containment_repair_signals(config: &ReadConfig) -> Option<Value> {
    config.daemon_fingerprint.as_deref()?;
    if !cfg!(any(target_os = "macos", target_os = "linux")) {
        let signals: Map<_, _> = CONTAINMENT_CHECK_IDS
            .map(|check| {
                (
                    check.to_owned(),
                    json!({"status": "fail", "reason_code": "unsupported_platform"}),
                )
            })
            .into_iter()
            .collect();
        return Some(json!({"signals": signals}));
    }
    let (_, response) = containment_health(config)?;
    let signals = response
        .get("containment_health")
        .filter(|evidence| !evidence.is_null())
        .and_then(containment_evidence_signals);
    Some(json!({"signals": signals}))
}

fn containment_evidence_signals(evidence: &Value) -> Option<Map<String, Value>> {
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_micros(),
    )
    .ok()?;
    let signals = guard_command::protection_health_facts::containment_signals(Some(evidence), now);
    Some(
        CONTAINMENT_CHECK_IDS
            .into_iter()
            .zip(signals)
            .map(|(check, signal)| {
                (
                    check.to_owned(),
                    json!({"status": signal.status(), "reason_code": signal.reason_code()}),
                )
            })
            .collect(),
    )
}

#[cfg(all(test, unix))]
#[path = "daemon_edge_network_tests.rs"]
mod tests;
