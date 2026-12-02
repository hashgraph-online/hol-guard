//! First-party user secret storage backed by the operating-system store.

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use serde_json::Value;
use zeroize::Zeroizing;

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use crate::policy_store::approval_enrollment::{
    delete_native_secret as platform_delete_native_secret,
    read_native_secret as platform_read_native_secret,
    write_native_secret as platform_write_native_secret,
};

pub(crate) const USER_SECRET_NAMESPACE: &str = "org.hashgraphonline.hol-guard.user-secrets.v1";
pub(crate) const MAX_SECRET_BYTES: usize = 16 * 1024;
const ENVELOPE_VERSION: &str = "guard-secret-envelope.v1";
const WRAPPING_KEY_NAMESPACE: &str = "org.hashgraphonline.hol-guard.user-secrets-key.v1";
const WRAPPING_KEY_ACCOUNT: &str = "installation";
const WRAPPING_KEY_BYTES: usize = 32;
const ENVELOPE_STORAGE_BYTES: usize = 64 * 1024;
const NONCE_BYTES: usize = 12;

#[allow(dead_code)]
pub(crate) struct NativeSecret(Zeroizing<String>);

#[allow(dead_code)]
impl NativeSecret {
    pub(crate) fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    pub(crate) fn expose(&self) -> &str {
        self.0.as_str()
    }

    pub(crate) fn into_inner(self) -> Zeroizing<String> {
        self.0
    }
}

impl std::fmt::Debug for NativeSecret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("NativeSecret(REDACTED)")
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
pub(crate) fn read(account: &str) -> Result<Option<NativeSecret>, String> {
    validate_account(account)?;
    let Some(stored) =
        platform_read_native_secret(USER_SECRET_NAMESPACE, account, ENVELOPE_STORAGE_BYTES)?
    else {
        return Ok(None);
    };
    match open_envelope(&stored, account)? {
        Some(value) => Ok(Some(NativeSecret::new(value))),
        None => {
            // Values written before the envelope was introduced are migrated on
            // first read. The plaintext exists only in the bounded resident
            // scope, and the rewrite fails closed if the platform store is
            // unavailable.
            validate_plaintext(&stored)?;
            write(account, &stored)?;
            Ok(Some(NativeSecret::new(stored)))
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
pub(crate) fn read(account: &str) -> Result<Option<NativeSecret>, String> {
    validate_account(account)?;
    Err("native_secret_store_unavailable".to_owned())
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
pub(crate) fn write(account: &str, value: &str) -> Result<(), String> {
    validate_account(account)?;
    validate_plaintext(value)?;
    let envelope = seal_envelope(value, account)?;
    platform_write_native_secret(
        USER_SECRET_NAMESPACE,
        account,
        &envelope,
        ENVELOPE_STORAGE_BYTES,
    )?;
    let verified =
        platform_read_native_secret(USER_SECRET_NAMESPACE, account, ENVELOPE_STORAGE_BYTES)?;
    if verified.as_deref() != Some(envelope.as_str()) {
        let _ = platform_delete_native_secret(USER_SECRET_NAMESPACE, account);
        return Err("native_secret_store_write_verification_failed".to_owned());
    }
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
pub(crate) fn delete(account: &str) -> Result<(), String> {
    validate_account(account)?;
    platform_delete_native_secret(USER_SECRET_NAMESPACE, account)
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
pub(crate) fn delete(account: &str) -> Result<(), String> {
    validate_account(account)?;
    Err("native_secret_store_unavailable".to_owned())
}

fn validate_plaintext(value: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > MAX_SECRET_BYTES || value.chars().any(char::is_control) {
        return Err("native_secret_store_invalid".to_owned());
    }
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn wrapping_key() -> Result<Zeroizing<Vec<u8>>, String> {
    let existing = platform_read_native_secret(
        WRAPPING_KEY_NAMESPACE,
        WRAPPING_KEY_ACCOUNT,
        WRAPPING_KEY_BYTES * 2,
    )?;
    if let Some(encoded) = existing {
        return decode_wrapping_key(&encoded);
    }
    let mut candidate = Zeroizing::new(vec![0_u8; WRAPPING_KEY_BYTES]);
    getrandom::fill(&mut candidate)
        .map_err(|_| "native_secret_store_entropy_unavailable".to_owned())?;
    let encoded = hex::encode(&*candidate);
    platform_write_native_secret(
        WRAPPING_KEY_NAMESPACE,
        WRAPPING_KEY_ACCOUNT,
        &encoded,
        WRAPPING_KEY_BYTES * 2,
    )?;
    let persisted = platform_read_native_secret(
        WRAPPING_KEY_NAMESPACE,
        WRAPPING_KEY_ACCOUNT,
        WRAPPING_KEY_BYTES * 2,
    )?
    .ok_or_else(|| "native_secret_store_unavailable".to_owned())?;
    decode_wrapping_key(&persisted)
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn decode_wrapping_key(encoded: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let bytes = hex::decode(encoded).map_err(|_| "native_secret_store_invalid".to_owned())?;
    if bytes.len() != WRAPPING_KEY_BYTES {
        return Err("native_secret_store_invalid".to_owned());
    }
    Ok(Zeroizing::new(bytes))
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn seal_envelope(value: &str, account: &str) -> Result<String, String> {
    let key = wrapping_key()?;
    seal_envelope_with_key(value, account, &key)
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn seal_envelope_with_key(value: &str, account: &str, key_bytes: &[u8]) -> Result<String, String> {
    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes)
        .map_err(|_| "native_secret_store_crypto_unavailable".to_owned())?;
    let key = LessSafeKey::new(unbound);
    let mut nonce_bytes = [0_u8; NONCE_BYTES];
    getrandom::fill(&mut nonce_bytes)
        .map_err(|_| "native_secret_store_entropy_unavailable".to_owned())?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut ciphertext = value.as_bytes().to_vec();
    key.seal_in_place_append_tag(nonce, associated_data(account), &mut ciphertext)
        .map_err(|_| "native_secret_store_crypto_unavailable".to_owned())?;
    serde_json::to_string(&serde_json::json!({
        "version": ENVELOPE_VERSION,
        "nonce": hex::encode(nonce_bytes),
        "ciphertext": hex::encode(ciphertext),
    }))
    .map_err(|_| "native_secret_store_invalid".to_owned())
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn open_envelope(stored: &str, account: &str) -> Result<Option<String>, String> {
    let key = wrapping_key()?;
    open_envelope_with_key(stored, account, &key)
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn open_envelope_with_key(
    stored: &str,
    account: &str,
    key_bytes: &[u8],
) -> Result<Option<String>, String> {
    let Ok(payload) = serde_json::from_str::<Value>(stored) else {
        return Ok(None);
    };
    if payload.get("version").and_then(Value::as_str) != Some(ENVELOPE_VERSION) {
        return Ok(None);
    }
    let nonce_hex = payload
        .get("nonce")
        .and_then(Value::as_str)
        .ok_or_else(|| "native_secret_store_invalid".to_owned())?;
    let ciphertext_hex = payload
        .get("ciphertext")
        .and_then(Value::as_str)
        .ok_or_else(|| "native_secret_store_invalid".to_owned())?;
    let nonce_bytes: [u8; NONCE_BYTES] = hex::decode(nonce_hex)
        .map_err(|_| "native_secret_store_invalid".to_owned())?
        .try_into()
        .map_err(|_| "native_secret_store_invalid".to_owned())?;
    let mut plaintext = Zeroizing::new(
        hex::decode(ciphertext_hex).map_err(|_| "native_secret_store_invalid".to_owned())?,
    );
    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes)
        .map_err(|_| "native_secret_store_crypto_unavailable".to_owned())?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let value = key
        .open_in_place(nonce, associated_data(account), &mut plaintext)
        .map_err(|_| "native_secret_store_integrity_failed".to_owned())?;
    let value =
        String::from_utf8(value.to_vec()).map_err(|_| "native_secret_store_invalid".to_owned())?;
    validate_plaintext(&value)?;
    Ok(Some(value))
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn associated_data(account: &str) -> Aad<Vec<u8>> {
    let mut data = Vec::with_capacity(19 + account.len());
    let prefix = b"hol-guard-secret-v1\0";
    data.extend_from_slice(prefix);
    data.extend_from_slice(account.as_bytes());
    Aad::from(data)
}

fn validate_account(account: &str) -> Result<(), String> {
    if account.is_empty()
        || account.len() > 128
        || account
            .bytes()
            .any(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_')))
    {
        return Err("native_secret_store_invalid".to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_debug_output_is_redacted() {
        let value = NativeSecret::new("fixture-value-7".to_owned());
        assert_eq!(format!("{value:?}"), "NativeSecret(REDACTED)");
        assert!(!format!("{value:?}").contains("fixture-value-7"));
    }

    #[test]
    fn account_validation_is_bounded() {
        assert!(validate_account("ref.digest").is_ok());
        assert!(validate_account("").is_err());
        assert!(validate_account("a/b").is_err());
        assert!(validate_account(&"a".repeat(129)).is_err());
    }

    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    #[test]
    fn envelope_round_trip_is_authenticated_and_account_bound() {
        let key = [7_u8; WRAPPING_KEY_BYTES];
        let stored = seal_envelope_with_key("fixture-value-7", "ref.digest", &key).unwrap();
        assert_eq!(
            open_envelope_with_key(&stored, "ref.digest", &key).unwrap(),
            Some("fixture-value-7".to_owned())
        );
        assert_eq!(
            open_envelope_with_key(&stored, "other.digest", &key).unwrap_err(),
            "native_secret_store_integrity_failed"
        );
        let mut tampered: Value = serde_json::from_str(&stored).unwrap();
        tampered["ciphertext"] = Value::String("00".to_owned());
        let tampered = serde_json::to_string(&tampered).unwrap();
        assert_eq!(
            open_envelope_with_key(&tampered, "ref.digest", &key).unwrap_err(),
            "native_secret_store_integrity_failed"
        );
    }
}
