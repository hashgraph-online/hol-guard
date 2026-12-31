//! Resolve the encrypted payload reference the Pi and Oh My Pi extensions
//! send when a hook payload is too large to inline.
//!
//! The extension writes the serialized payload, sealed with AES-256-GCM under
//! a one-time key, to a private `hol-guard-hook-payload-*` directory under the
//! temporary root and sends only its path, digest, key and nonce. The file is
//! read only where Guard's own writer could have put it, only up to the size
//! the daemon reserved for it, and only when its digest and tag both verify.

use std::io::Read;
use std::path::Path;

use base64ct::{Base64UrlUnpadded, Encoding};
use guard_contracts::{GuardHookEnvelopeV2, GuardHookPayloadKindV2};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// The most ciphertext a reference may name, matching the daemon's
/// admission reservation and the extension's writer cap.
const MAX_REFERENCE_BYTES: u64 = 5 * 1024 * 1024;
const KEY_BYTES: usize = 32;
const NONCE_BYTES: usize = 12;
const INVALID: &str = "native_hook_payload_ref_invalid";
/// Fields the extension copies onto the reference payload; the resolved
/// payload must agree with each one it carries.
const BOUND_FIELDS: [&str; 2] = ["hook_event_name", "tool_name"];

/// Put the payload an encrypted reference names in place of the reference,
/// and say which kind of payload the policy join reviews.
///
/// The receipt keeps the kind the hook sent. The join sees a large file read
/// as the file read it is, so size never changes its action.
pub(crate) fn settle(
    event_name: &str,
    envelope: &mut GuardHookEnvelopeV2,
    kind: &GuardHookPayloadKindV2,
) -> Result<GuardHookPayloadKindV2, String> {
    if *kind != GuardHookPayloadKindV2::EncryptedPayloadRef {
        return Ok(kind.clone());
    }
    envelope.raw_payload = hydrate(event_name, envelope)?;
    match crate::edge::payload_kind(&envelope.raw_payload)? {
        GuardHookPayloadKindV2::SourceFileRef => Ok(GuardHookPayloadKindV2::SourceFileRef),
        _ => Ok(kind.clone()),
    }
}

/// The payload the edge reviews for an encrypted reference.
///
/// A tool result too large to inline arrives as an encrypted reference and is
/// reviewed as the payload it names; the request identity the edge already
/// derived stays bound to the reference the hook sent. A pre-tool reference
/// is still refused: its identity keys approvals the reference cannot carry.
fn hydrate(event_name: &str, envelope: &GuardHookEnvelopeV2) -> Result<Value, String> {
    if event_name != "PostToolUse" {
        return Err("native_hook_encrypted_payload_unsupported".to_owned());
    }
    let mut resolved = envelope.clone();
    resolved.raw_payload = resolve(&envelope.raw_payload, &std::env::temp_dir())?;
    // The payload the reference names must route as the event it arrived as,
    // whichever alias it spells that event with.
    if crate::edge::authoritative_event(&resolved)? != event_name {
        return Err("native_hook_event_mismatch".to_owned());
    }
    Ok(resolved.raw_payload)
}

/// The inline payload a `guard_payload_ref` stands for.
pub(crate) fn resolve(payload: &Value, temp_dir: &Path) -> Result<Value, String> {
    let outer = payload.as_object().ok_or(INVALID)?;
    let reference = outer
        .get("guard_payload_ref")
        .and_then(Value::as_object)
        .ok_or(INVALID)?;
    let text = |name: &str| reference.get(name).and_then(Value::as_str).ok_or(INVALID);
    if reference.get("version").and_then(Value::as_u64) != Some(1)
        || text("encoding")? != "json"
        || text("encryption")? != "aes-256-gcm"
    {
        return Err(INVALID.to_owned());
    }
    let digest = text("sha256")?.trim().to_ascii_lowercase();
    let key = decode_exact(text("key")?, KEY_BYTES)?;
    let nonce = decode_exact(text("nonce")?, NONCE_BYTES)?;
    let path = crate::hook_path_rules::trusted_payload_reference(text("path")?, temp_dir)
        .ok_or("native_hook_payload_ref_untrusted")?;
    let mut sealed = Vec::new();
    open_regular(&path)
        .and_then(|file| file.take(MAX_REFERENCE_BYTES + 1).read_to_end(&mut sealed))
        .map_err(|_| "native_hook_payload_ref_unreadable")?;
    if sealed.len() as u64 > MAX_REFERENCE_BYTES {
        return Err("native_hook_payload_ref_too_large".to_owned());
    }
    if hex::encode(Sha256::digest(&sealed)) != digest {
        return Err("native_hook_payload_ref_digest_mismatch".to_owned());
    }
    let opened = open(&key, &nonce, &mut sealed)?;
    let resolved: Map<String, Value> =
        serde_json::from_slice(opened).map_err(|_| "native_hook_payload_ref_payload_invalid")?;
    // A reference never names another reference. The payload may describe the
    // file a read returned: that `guard_source_ref` names no payload, and the
    // review resolves, reads and scans the file itself as for an inline one.
    if resolved.contains_key("guard_payload_ref") {
        return Err("native_hook_payload_ref_payload_invalid".to_owned());
    }
    for field in BOUND_FIELDS {
        if let Some(expected) = outer.get(field) {
            if resolved.get(field) != Some(expected) {
                return Err("native_hook_payload_ref_mismatch".to_owned());
            }
        }
    }
    Ok(Value::Object(resolved))
}

/// Open the file the path check settled without following a link or waiting
/// on a pipe swapped in after that check, and read it only if it is still a
/// regular file.
fn open_regular(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other(
            "payload reference is not a regular file",
        ));
    }
    Ok(file)
}

fn decode_exact(value: &str, length: usize) -> Result<Vec<u8>, String> {
    Base64UrlUnpadded::decode_vec(value)
        .ok()
        .filter(|bytes| bytes.len() == length)
        .ok_or_else(|| INVALID.to_owned())
}

fn open<'a>(key: &[u8], nonce: &[u8], sealed: &'a mut [u8]) -> Result<&'a [u8], String> {
    let failed = || "native_hook_payload_ref_decrypt_failed".to_owned();
    let key = UnboundKey::new(&AES_256_GCM, key).map_err(|_| failed())?;
    let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| failed())?;
    LessSafeKey::new(key)
        .open_in_place(nonce, Aad::empty(), sealed)
        .map(|plain| &*plain)
        .map_err(|_| failed())
}

#[cfg(all(test, unix))]
#[path = "edge_payload_reference_tests.rs"]
pub(crate) mod tests;
