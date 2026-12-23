//! The dashboard session a signed link carries, signed as
//! `build_local_dashboard_session_token` signs one.

use base64ct::{Base64UrlUnpadded, Encoding};
use hmac::{Hmac, Mac};
use sha2::Sha256;

use super::{SESSION_AUDIENCE, SESSION_PREFIX, SESSION_TTL_MICROS, SESSION_VERSION};
use crate::policy_bundle_time::micros_to_utc_isoformat;

/// `build_local_dashboard_session_token(auth_token=..., surface=...)` at
/// `now_micros` (UTC microseconds since the epoch).
pub(crate) fn session_token(auth_token: &str, surface: &str, now_micros: i64) -> Option<String> {
    bound_session_token(auth_token, surface, &[], now_micros)
}

/// A session for `surface` that also carries each `(claim, value)` in
/// `bindings`, so the daemon can hold it to them. Claim names use the
/// surface alphabet and values may add dots; anything else is refused
/// rather than escaped.
pub(crate) fn bound_session_token(
    auth_token: &str,
    surface: &str,
    bindings: &[(&str, &str)],
    now_micros: i64,
) -> Option<String> {
    let word = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_';
    if !surface.bytes().all(word) {
        return None;
    }
    let mut extra = String::new();
    for (claim, value) in bindings {
        let claim_ok = !claim.is_empty() && claim.bytes().all(word);
        let value_ok = !value.is_empty() && value.bytes().all(|byte| word(byte) || byte == b'.');
        if !claim_ok || !value_ok {
            return None;
        }
        extra.push_str(&format!(",\"{claim}\":\"{value}\""));
    }
    let started = micros_to_utc_isoformat(now_micros, "+00:00")?;
    let expires = micros_to_utc_isoformat(now_micros.checked_add(SESSION_TTL_MICROS)?, "+00:00")?;
    let payload = format!(
        "{{\"aud\":\"{SESSION_AUDIENCE}\",\"version\":\"{SESSION_VERSION}\",\"surface\":\"{surface}\",\"expires_at\":\"{expires}\",\"session_started_at\":\"{started}\"{extra}}}"
    );
    let encoded = Base64UrlUnpadded::encode_string(payload.as_bytes());
    let mut mac = <Hmac<Sha256>>::new_from_slice(auth_token.as_bytes()).ok()?;
    mac.update(encoded.as_bytes());
    let signature = Base64UrlUnpadded::encode_string(&mac.finalize().into_bytes());
    Some(format!("{SESSION_PREFIX}.{encoded}.{signature}"))
}
