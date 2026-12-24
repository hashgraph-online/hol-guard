use guard_contracts::AgentNetworkAlphaCapability;
use serde_json::{json, Value};
use std::path::Path;

const PROVISIONED_CAPABILITY_FILE: &str = "agent-network-alpha-capability.json";
// Leave room to encode the assertion as base64url under the Broker's
// 16 KiB capability header limit.
pub(super) const MAX_CAPABILITY_BYTES: usize = 12 * 1024;

/// Return the release-signed capability provisioned for this alpha artifact.
/// The runtime never manufactures a release assertion or private signing key.
pub(crate) fn capability(home: &Path) -> (u16, Value) {
    if !crate::guard_config_load::network_alpha_eligible()
        || !crate::guard_config_load::agent_networks_enabled(home)
    {
        // Capability discovery is intentionally indistinguishable from an
        // unknown route until the alpha artifact and opt-in are both active.
        return (404, json!({"error":"not_found"}));
    }
    let capability = match provisioned_for_build(home) {
        Ok(value) => value,
        Err(code) => return (503, json!({"error":code})),
    };
    (
        200,
        serde_json::to_value(capability)
            .unwrap_or_else(|_| json!({"error":"alpha_capability_invalid"})),
    )
}

pub(super) fn provisioned_for_build(
    home: &Path,
) -> Result<AgentNetworkAlphaCapability, &'static str> {
    let capability = read_provisioned_capability(home)?;
    valid_for_build(&capability, chrono::Utc::now())
        .then_some(capability)
        .ok_or("alpha_capability_invalid")
}

pub(super) fn valid_for_build(
    capability: &AgentNetworkAlphaCapability,
    now: chrono::DateTime<chrono::Utc>,
) -> bool {
    capability.validate().is_ok()
        && option_env!("HOL_GUARD_PACKAGE_VERSION") == Some(capability.package_version.as_str())
        && capability.build_identity == crate::BUILD_SHA
        && valid_window(&capability.issued_at, &capability.expires_at, now)
}

fn valid_window(issued: &str, expires: &str, now: chrono::DateTime<chrono::Utc>) -> bool {
    let (Ok(start), Ok(end)) = (
        chrono::DateTime::parse_from_rfc3339(issued),
        chrono::DateTime::parse_from_rfc3339(expires),
    ) else {
        return false;
    };
    start <= now && now < end && end - start <= chrono::Duration::hours(24)
}

fn read_provisioned_capability(
    home: &Path,
) -> Result<guard_contracts::AgentNetworkAlphaCapability, &'static str> {
    const INVALID: &str = "alpha_capability_invalid";
    match std::env::var("HOL_GUARD_AGENT_NETWORK_CAPABILITY") {
        Ok(encoded) => return parse_provisioned_capability(encoded.as_bytes()),
        Err(std::env::VarError::NotPresent) => {}
        Err(std::env::VarError::NotUnicode(_)) => return Err(INVALID),
    }
    read_capability_file(&home.join(PROVISIONED_CAPABILITY_FILE))
}

fn read_capability_file(
    path: &Path,
) -> Result<guard_contracts::AgentNetworkAlphaCapability, &'static str> {
    let input =
        guard_secure_fs::read_stable(path, MAX_CAPABILITY_BYTES, false).map_err(|error| {
            if matches!(error, guard_secure_fs::SecureReadError::ReadFailed)
                && std::fs::symlink_metadata(path)
                    .is_err_and(|cause| cause.kind() == std::io::ErrorKind::NotFound)
            {
                "alpha_capability_unavailable"
            } else {
                "alpha_capability_invalid"
            }
        })?;
    parse_provisioned_capability(&input.bytes)
}

fn parse_provisioned_capability(
    encoded: &[u8],
) -> Result<guard_contracts::AgentNetworkAlphaCapability, &'static str> {
    const INVALID: &str = "alpha_capability_invalid";
    if encoded.len() > MAX_CAPABILITY_BYTES {
        return Err(INVALID);
    }
    serde_json::from_slice(encoded).map_err(|_| INVALID)
}

#[cfg(test)]
mod capability_file_tests {
    use super::*;

    #[test]
    fn accepts_only_current_assertions_lasting_at_most_one_day() {
        let now = "2026-12-01T00:00:00Z"
            .parse::<chrono::DateTime<chrono::Utc>>()
            .unwrap();
        let start = "2026-12-01T01:00:00+01:00";
        let end = "2026-12-02T00:00:00Z";
        assert!(valid_window(start, end, now));
        assert!(!valid_window(start, "2026-12-02T00:00:00.001Z", now));
        assert!(!valid_window("2026-12-01T00:00:01Z", end, now));
        assert!(!valid_window("2026-11-30T23:00:00Z", start, now));
        assert!(!valid_window("invalid", end, now));
        assert!(!valid_window(start, "invalid", now));
    }

    #[test]
    fn reads_a_bounded_release_assertion_from_guard_home() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join(PROVISIONED_CAPABILITY_FILE);
        assert_eq!(
            read_capability_file(&path),
            Err("alpha_capability_unavailable")
        );
        let encoded = json!({
            "schema_version": "network-alpha-capability/v1",
            "build_identity": "0".repeat(40),
            "package_version": "3.63.0a1",
            "release_channel": "alpha",
            "artifact_reference": format!("sha256:{}", "a".repeat(64)),
            "runtime_public_key": "A".repeat(43),
            "protocol_version": "hol-agent-network/1",
            "issued_at": "2026-11-30T00:00:00Z",
            "expires_at": "2026-12-01T00:00:00Z",
            "revocation_reference": "test",
            "signing_key_id": "test",
            "signature": "A".repeat(86)
        });
        std::fs::write(&path, encoded.to_string()).unwrap();
        assert_eq!(
            read_capability_file(&path).unwrap().build_identity,
            "0".repeat(40)
        );
        std::fs::write(&path, " ".repeat(MAX_CAPABILITY_BYTES + 1)).unwrap();
        assert_eq!(read_capability_file(&path), Err("alpha_capability_invalid"));
        std::fs::write(&path, b"{").unwrap();
        assert_eq!(read_capability_file(&path), Err("alpha_capability_invalid"));
    }

    #[cfg(unix)]
    #[test]
    fn refuses_a_symlink_even_when_the_target_is_missing() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join(PROVISIONED_CAPABILITY_FILE);
        std::os::unix::fs::symlink(home.path().join("missing"), &path).unwrap();
        assert_eq!(read_capability_file(&path), Err("alpha_capability_invalid"));
    }
}
