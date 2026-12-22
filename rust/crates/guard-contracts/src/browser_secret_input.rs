//! Origin-bound secret input capability for owned browser sessions.
//!
//! The request is metadata only. It names the already-approved secret reference,
//! browser session, field and origin by digest. A browser driver may use the
//! validated request as a one-use handoff to a protected input channel, but the
//! secret value never enters this contract or a browser action card.

use serde::{Deserialize, Serialize};

use crate::sha256_hex_is_valid;

pub const BROWSER_SECRET_INPUT_SCHEMA_V1: &str = "guard-browser-secret-input-request.v1";
pub const BROWSER_SECRET_INPUT_VERSION_V1: u32 = 1;
pub const BROWSER_SECRET_INPUT_MAX_PURPOSE_BYTES: usize = 128;
pub const BROWSER_SECRET_INPUT_MAX_TTL_MS: u64 = 15 * 60 * 1_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BrowserSecretInputRequestV1 {
    pub schema: String,
    pub version: u32,
    pub reference_digest: String,
    pub session_ref_digest: String,
    pub origin: String,
    pub frame_ref_digest: Option<String>,
    pub field_ref_digest: String,
    pub purpose: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub one_use: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserSecretInputErrorV1 {
    Schema,
    Version,
    Digest,
    Origin,
    Purpose,
    Expiry,
    Reusable,
}

impl BrowserSecretInputErrorV1 {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Schema => "browser_secret_input_schema_invalid",
            Self::Version => "browser_secret_input_version_invalid",
            Self::Digest => "browser_secret_input_digest_invalid",
            Self::Origin => "browser_secret_input_origin_invalid",
            Self::Purpose => "browser_secret_input_purpose_invalid",
            Self::Expiry => "browser_secret_input_expiry_invalid",
            Self::Reusable => "browser_secret_input_reuse_invalid",
        }
    }
}

impl BrowserSecretInputRequestV1 {
    /// Validate the metadata that can cross the browser-driver boundary.
    /// `now_ms` is supplied by the resident so a caller cannot extend a lease
    /// by choosing a different clock.
    pub fn validate(&self, now_ms: u64) -> Result<(), BrowserSecretInputErrorV1> {
        if self.schema != BROWSER_SECRET_INPUT_SCHEMA_V1 {
            return Err(BrowserSecretInputErrorV1::Schema);
        }
        if self.version != BROWSER_SECRET_INPUT_VERSION_V1 {
            return Err(BrowserSecretInputErrorV1::Version);
        }
        if !sha256_hex_is_valid(&self.reference_digest)
            || !sha256_hex_is_valid(&self.session_ref_digest)
            || !sha256_hex_is_valid(&self.field_ref_digest)
            || self
                .frame_ref_digest
                .as_deref()
                .is_some_and(|digest| !sha256_hex_is_valid(digest))
        {
            return Err(BrowserSecretInputErrorV1::Digest);
        }
        if !is_safe_origin(&self.origin) {
            return Err(BrowserSecretInputErrorV1::Origin);
        }
        if self.purpose.is_empty()
            || self.purpose.len() > BROWSER_SECRET_INPUT_MAX_PURPOSE_BYTES
            || self.purpose.chars().any(char::is_control)
        {
            return Err(BrowserSecretInputErrorV1::Purpose);
        }
        if !self.one_use
            || self.issued_at_ms > now_ms
            || self.expires_at_ms <= now_ms
            || self.expires_at_ms < self.issued_at_ms
            || self.expires_at_ms.saturating_sub(self.issued_at_ms)
                > BROWSER_SECRET_INPUT_MAX_TTL_MS
        {
            return Err(if self.one_use {
                BrowserSecretInputErrorV1::Expiry
            } else {
                BrowserSecretInputErrorV1::Reusable
            });
        }
        Ok(())
    }
}

fn is_safe_origin(origin: &str) -> bool {
    let Some((scheme, rest)) = origin.split_once("://") else {
        return false;
    };
    if scheme != "https" {
        return false;
    }
    if rest.is_empty() || rest.contains(['/', '?', '#', '@']) {
        return false;
    }
    let (host, port) = match rest.split_once(':') {
        Some((host, port))
            if !port.is_empty()
                && port.bytes().all(|byte| byte.is_ascii_digit())
                && matches!(port.parse::<u16>(), Ok(value) if value != 0) =>
        {
            (host, Some(port))
        }
        Some(_) => return false,
        None => (rest, None),
    };
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.starts_with('-')
        || host.ends_with('-')
        || host.contains("..")
        || !host.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
    {
        return false;
    }
    port.is_none_or(|port| port.parse::<u16>().is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> BrowserSecretInputRequestV1 {
        BrowserSecretInputRequestV1 {
            schema: BROWSER_SECRET_INPUT_SCHEMA_V1.to_owned(),
            version: 1,
            reference_digest: "a".repeat(64),
            session_ref_digest: "b".repeat(64),
            origin: "https://login.example.test".to_owned(),
            frame_ref_digest: Some("c".repeat(64)),
            field_ref_digest: "d".repeat(64),
            purpose: "synthetic sign-in".to_owned(),
            issued_at_ms: 1_000,
            expires_at_ms: 10_000,
            one_use: true,
        }
    }

    #[test]
    fn accepts_bounded_origin_bound_request() {
        assert_eq!(request().validate(2_000), Ok(()));
    }

    #[test]
    fn refuses_reuse_bad_origin_and_expired_request() {
        let mut reusable = request();
        reusable.one_use = false;
        assert_eq!(
            reusable.validate(2_000),
            Err(BrowserSecretInputErrorV1::Reusable)
        );
        let mut bad_origin = request();
        bad_origin.origin = "https://user:password@example.test".to_owned();
        assert_eq!(
            bad_origin.validate(2_000),
            Err(BrowserSecretInputErrorV1::Origin)
        );
        let mut expired = request();
        expired.expires_at_ms = 1_500;
        assert_eq!(
            expired.validate(2_000),
            Err(BrowserSecretInputErrorV1::Expiry)
        );
        let mut future = request();
        future.issued_at_ms = 3_000;
        future.expires_at_ms = 10_000;
        assert_eq!(
            future.validate(2_000),
            Err(BrowserSecretInputErrorV1::Expiry)
        );
        for origin in [
            "https://login.example.test:abc",
            "https://login.example.test:99999",
            "https://login.example.test:+443",
        ] {
            let mut malformed = request();
            malformed.origin = origin.to_owned();
            assert_eq!(
                malformed.validate(2_000),
                Err(BrowserSecretInputErrorV1::Origin)
            );
        }
    }
}
