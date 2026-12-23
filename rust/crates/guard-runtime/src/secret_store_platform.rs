//! First-party user secret storage backed by the operating-system store.

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use serde_json::Value;
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use sha2::{Digest, Sha256};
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
trait SecretBackend {
    fn read(
        &self,
        namespace: &str,
        account: &str,
        max_bytes: usize,
    ) -> Result<Option<String>, String>;
    fn write(
        &self,
        namespace: &str,
        account: &str,
        value: &str,
        max_bytes: usize,
    ) -> Result<(), String>;
    fn delete(&self, namespace: &str, account: &str) -> Result<(), String>;
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
struct PlatformBackend;

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
impl SecretBackend for PlatformBackend {
    fn read(
        &self,
        namespace: &str,
        account: &str,
        max_bytes: usize,
    ) -> Result<Option<String>, String> {
        platform_read_native_secret(namespace, account, max_bytes)
    }

    fn write(
        &self,
        namespace: &str,
        account: &str,
        value: &str,
        max_bytes: usize,
    ) -> Result<(), String> {
        platform_write_native_secret(namespace, account, value, max_bytes)
    }

    fn delete(&self, namespace: &str, account: &str) -> Result<(), String> {
        platform_delete_native_secret(namespace, account)
    }
}

/// Checks whether a record exists in the native store without opening the
/// authenticated envelope or materializing plaintext in memory.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
pub(crate) fn has_record(account: &str) -> Result<bool, String> {
    validate_account(account)?;
    platform_read_native_secret(USER_SECRET_NAMESPACE, account, ENVELOPE_STORAGE_BYTES)
        .map(|found| found.is_some())
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
pub(crate) fn has_record(account: &str) -> Result<bool, String> {
    validate_account(account)?;
    Err("native_secret_store_unavailable".to_owned())
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
pub(crate) fn read(account: &str) -> Result<Option<NativeSecret>, String> {
    validate_account(account)?;
    let Some(stored) =
        platform_read_native_secret(USER_SECRET_NAMESPACE, account, ENVELOPE_STORAGE_BYTES)?
    else {
        return Ok(None);
    };
    // A value without the authenticated envelope is rejected. Re-saving a
    // legacy record through `set` is explicit, so a read cannot reinterpret a
    // replaced or downgraded credential as trusted plaintext.
    Ok(Some(NativeSecret::new(open_envelope(
        &PlatformBackend,
        &stored,
        account,
    )?)))
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
pub(crate) fn read(account: &str) -> Result<Option<NativeSecret>, String> {
    validate_account(account)?;
    Err("native_secret_store_unavailable".to_owned())
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
pub(crate) fn write(account: &str, value: &str) -> Result<(), String> {
    write_with(&PlatformBackend, account, value)
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn write_with(backend: &dyn SecretBackend, account: &str, value: &str) -> Result<(), String> {
    validate_account(account)?;
    validate_plaintext(value)?;
    let stored = backend.read(USER_SECRET_NAMESPACE, account, ENVELOPE_STORAGE_BYTES)?;
    // On macOS every keychain change rewrites the whole login keychain file, and a
    // write here makes three of them: the new wrapping key, the envelope and the old
    // key's removal. Re-importing an env file of a hundred entries therefore became
    // hundreds of file rewrites in a few minutes and left securityd starved. A stored
    // envelope that already opens to this value is kept as it is.
    if stored_value_unchanged(stored.as_deref(), account, value, |stored, account| {
        open_envelope(backend, stored, account)
    }) {
        return Ok(());
    }
    let previous_key_id = stored.as_deref().and_then(envelope_key_id);
    let envelope = seal_envelope(backend, value, account)?;
    let new_key_id = envelope_key_id(&envelope);
    backend.write(
        USER_SECRET_NAMESPACE,
        account,
        &envelope,
        ENVELOPE_STORAGE_BYTES,
    )?;
    let verified = backend.read(USER_SECRET_NAMESPACE, account, ENVELOPE_STORAGE_BYTES)?;
    if verified.as_deref() != Some(envelope.as_str()) {
        let _ = backend.delete(USER_SECRET_NAMESPACE, account);
        if let Some(key_id) = new_key_id.as_ref() {
            let _ = backend.delete(WRAPPING_KEY_NAMESPACE, &format!("key.{key_id}"));
        }
        return Err("native_secret_store_write_verification_failed".to_owned());
    }
    if let Some(key_id) = previous_key_id {
        if Some(key_id.as_str()) != new_key_id.as_deref() {
            let _ = backend.delete(WRAPPING_KEY_NAMESPACE, &format!("key.{key_id}"));
        }
    }
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
pub(crate) fn write(account: &str, _value: &str) -> Result<(), String> {
    validate_account(account)?;
    Err("native_secret_store_unavailable".to_owned())
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
pub(crate) fn delete(account: &str) -> Result<(), String> {
    validate_account(account)?;
    let stored =
        platform_read_native_secret(USER_SECRET_NAMESPACE, account, ENVELOPE_STORAGE_BYTES)?;
    let result = platform_delete_native_secret(USER_SECRET_NAMESPACE, account);
    if result.is_ok() {
        if let Some(stored) = stored {
            if let Some(key_id) = envelope_key_id(&stored) {
                let _ =
                    platform_delete_native_secret(WRAPPING_KEY_NAMESPACE, &format!("key.{key_id}"));
            }
        }
    }
    result
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
pub(crate) fn delete(account: &str) -> Result<(), String> {
    validate_account(account)?;
    Err("native_secret_store_unavailable".to_owned())
}

/// Whether `stored` is an envelope for `account` that opens to exactly `value`.
/// Anything that does not open, including a legacy or tampered record, is not
/// unchanged, so the caller rewrites it.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn stored_value_unchanged(
    stored: Option<&str>,
    account: &str,
    value: &str,
    open: impl FnOnce(&str, &str) -> Result<String, String>,
) -> bool {
    let Some(stored) = stored else {
        return false;
    };
    match open(stored, account) {
        Ok(current) => {
            let current = Zeroizing::new(current);
            crate::constant_time_eq(current.as_bytes(), value.as_bytes())
        }
        Err(_) => false,
    }
}

fn validate_plaintext(value: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > MAX_SECRET_BYTES || value.chars().any(char::is_control) {
        return Err("native_secret_store_invalid".to_owned());
    }
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn new_wrapping_key(backend: &dyn SecretBackend) -> Result<(String, Zeroizing<Vec<u8>>), String> {
    let mut candidate = Zeroizing::new(vec![0_u8; WRAPPING_KEY_BYTES]);
    getrandom::fill(&mut candidate)
        .map_err(|_| "native_secret_store_entropy_unavailable".to_owned())?;
    let key_id = key_id_for(&candidate);
    let account = format!("key.{key_id}");
    let encoded = hex::encode(&*candidate);
    backend.write(
        WRAPPING_KEY_NAMESPACE,
        &account,
        &encoded,
        WRAPPING_KEY_BYTES * 2,
    )?;
    let persisted = backend
        .read(WRAPPING_KEY_NAMESPACE, &account, WRAPPING_KEY_BYTES * 2)?
        .ok_or_else(|| "native_secret_store_unavailable".to_owned())?;
    Ok((key_id, decode_wrapping_key(&persisted)?))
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
fn seal_envelope(
    backend: &dyn SecretBackend,
    value: &str,
    account: &str,
) -> Result<String, String> {
    let (key_id, key) = new_wrapping_key(backend)?;
    seal_envelope_with_key(value, account, &key_id, &key)
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn seal_envelope_with_key(
    value: &str,
    account: &str,
    key_id: &str,
    key_bytes: &[u8],
) -> Result<String, String> {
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
        "key_id": key_id,
        "nonce": hex::encode(nonce_bytes),
        "ciphertext": hex::encode(ciphertext),
    }))
    .map_err(|_| "native_secret_store_invalid".to_owned())
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn open_envelope(
    backend: &dyn SecretBackend,
    stored: &str,
    account: &str,
) -> Result<String, String> {
    let key_id = envelope_key_id(stored).ok_or_else(|| "native_secret_store_invalid".to_owned())?;
    let key = backend
        .read(
            WRAPPING_KEY_NAMESPACE,
            &format!("key.{key_id}"),
            WRAPPING_KEY_BYTES * 2,
        )?
        .ok_or_else(|| "native_secret_store_integrity_failed".to_owned())?;
    let key = decode_wrapping_key(&key)?;
    open_envelope_with_key(stored, account, &key_id, &key)
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn open_envelope_with_key(
    stored: &str,
    account: &str,
    key_id: &str,
    key_bytes: &[u8],
) -> Result<String, String> {
    let payload = serde_json::from_str::<Value>(stored)
        .map_err(|_| "native_secret_store_integrity_failed".to_owned())?;
    if payload.get("version").and_then(Value::as_str) != Some(ENVELOPE_VERSION) {
        return Err("native_secret_store_integrity_failed".to_owned());
    }
    if payload.get("key_id").and_then(Value::as_str) != Some(key_id)
        || key_id_for(key_bytes) != key_id
    {
        return Err("native_secret_store_integrity_failed".to_owned());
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
    Ok(value)
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn envelope_key_id(stored: &str) -> Option<String> {
    serde_json::from_str::<Value>(stored)
        .ok()?
        .get("key_id")
        .and_then(Value::as_str)
        .filter(|value| value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .map(str::to_owned)
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn key_id_for(key_bytes: &[u8]) -> String {
    let mut digest = Sha256::new();
    digest.update(b"hol-guard-secret-key-v1\0");
    digest.update(key_bytes);
    hex::encode(digest.finalize())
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
        let key_id = key_id_for(&key);
        let stored =
            seal_envelope_with_key("fixture-value-7", "ref.digest", &key_id, &key).unwrap();
        assert_eq!(
            open_envelope_with_key(&stored, "ref.digest", &key_id, &key).unwrap(),
            "fixture-value-7"
        );
        assert_eq!(
            open_envelope_with_key(&stored, "other.digest", &key_id, &key).unwrap_err(),
            "native_secret_store_integrity_failed"
        );
        let mut tampered: Value = serde_json::from_str(&stored).unwrap();
        tampered["ciphertext"] = Value::String("00".to_owned());
        let tampered = serde_json::to_string(&tampered).unwrap();
        assert_eq!(
            open_envelope_with_key(&tampered, "ref.digest", &key_id, &key).unwrap_err(),
            "native_secret_store_integrity_failed"
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    #[test]
    fn rewriting_the_same_value_is_skipped_and_any_other_record_is_rewritten() {
        let key = [7_u8; WRAPPING_KEY_BYTES];
        let key_id = key_id_for(&key);
        let open =
            |stored: &str, account: &str| open_envelope_with_key(stored, account, &key_id, &key);
        let stored =
            seal_envelope_with_key("fixture-value-7", "ref.digest", &key_id, &key).unwrap();

        assert!(stored_value_unchanged(
            Some(&stored),
            "ref.digest",
            "fixture-value-7",
            open
        ));
        assert!(!stored_value_unchanged(
            Some(&stored),
            "ref.digest",
            "fixture-value-8",
            open
        ));
        assert!(!stored_value_unchanged(
            Some(&stored),
            "ref.digest",
            "fixture-value-77",
            open
        ));
        assert!(!stored_value_unchanged(
            Some(&stored),
            "other.digest",
            "fixture-value-7",
            open
        ));
        assert!(!stored_value_unchanged(
            None,
            "ref.digest",
            "fixture-value-7",
            open
        ));
        assert!(!stored_value_unchanged(
            Some("fixture-value-7"),
            "ref.digest",
            "fixture-value-7",
            open
        ));
        assert!(!stored_value_unchanged(
            Some(&stored),
            "ref.digest",
            "fixture-value-7",
            |_: &str, _: &str| Err("native_secret_store_unavailable".to_owned())
        ));
    }

    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    #[derive(Default)]
    struct MemoryBackend {
        items: std::cell::RefCell<std::collections::BTreeMap<(String, String), String>>,
        changes: std::cell::Cell<usize>,
    }

    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    impl SecretBackend for MemoryBackend {
        fn read(&self, namespace: &str, account: &str, _: usize) -> Result<Option<String>, String> {
            Ok(self
                .items
                .borrow()
                .get(&(namespace.to_owned(), account.to_owned()))
                .cloned())
        }

        fn write(
            &self,
            namespace: &str,
            account: &str,
            value: &str,
            _: usize,
        ) -> Result<(), String> {
            self.changes.set(self.changes.get() + 1);
            self.items
                .borrow_mut()
                .insert((namespace.to_owned(), account.to_owned()), value.to_owned());
            Ok(())
        }

        fn delete(&self, namespace: &str, account: &str) -> Result<(), String> {
            self.changes.set(self.changes.get() + 1);
            self.items
                .borrow_mut()
                .remove(&(namespace.to_owned(), account.to_owned()));
            Ok(())
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    #[test]
    fn writing_an_unchanged_secret_leaves_the_store_untouched() {
        let backend = MemoryBackend::default();
        write_with(&backend, "ref.digest", "fixture-value-7").unwrap();
        let first = backend.changes.get();
        assert_eq!(
            first, 2,
            "a new secret stores one wrapping key and one envelope"
        );
        let stored = backend.items.borrow().clone();

        for _ in 0..3 {
            write_with(&backend, "ref.digest", "fixture-value-7").unwrap();
        }
        assert_eq!(backend.changes.get(), first);
        assert_eq!(*backend.items.borrow(), stored);

        write_with(&backend, "ref.digest", "fixture-value-8").unwrap();
        assert_eq!(
            backend.changes.get(),
            first + 3,
            "a new value stores a key and an envelope and removes the old key"
        );
        assert_eq!(backend.items.borrow().len(), 2);
        let reopened = backend
            .read(USER_SECRET_NAMESPACE, "ref.digest", ENVELOPE_STORAGE_BYTES)
            .unwrap()
            .unwrap();
        assert_eq!(
            open_envelope(&backend, &reopened, "ref.digest").unwrap(),
            "fixture-value-8"
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    #[test]
    fn legacy_and_unknown_envelopes_fail_closed() {
        let key = [7_u8; WRAPPING_KEY_BYTES];
        let key_id = key_id_for(&key);
        assert_eq!(
            open_envelope_with_key("fixture-value-7", "ref.digest", &key_id, &key).unwrap_err(),
            "native_secret_store_integrity_failed"
        );
        let mut unknown: Value = serde_json::from_str(
            &seal_envelope_with_key("fixture-value-7", "ref.digest", &key_id, &key).unwrap(),
        )
        .unwrap();
        unknown["version"] = Value::String("guard-secret-envelope.v2".to_owned());
        let unknown = serde_json::to_string(&unknown).unwrap();
        assert_eq!(
            open_envelope_with_key(&unknown, "ref.digest", &key_id, &key).unwrap_err(),
            "native_secret_store_integrity_failed"
        );
    }
}
