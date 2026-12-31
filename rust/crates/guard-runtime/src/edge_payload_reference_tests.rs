use super::*;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use serde_json::json;
use tempfile::TempDir;

const KEY: [u8; 32] = [7; 32];
const NONCE: [u8; 12] = [9; 12];

/// A reference written the way the extension's `referencedPayload` writes
/// one, under the process temporary root.
pub(crate) fn written_reference(inner: &Value) -> (TempDir, Value) {
    let directory = tempfile::Builder::new()
        .prefix("hol-guard-hook-payload-")
        .tempdir_in(std::env::temp_dir())
        .expect("a payload directory");
    let mut sealed = serde_json::to_vec(inner).expect("a payload");
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &KEY).expect("a key"));
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(NONCE),
        Aad::empty(),
        &mut sealed,
    )
    .expect("sealed");
    let path = directory.path().join("payload.json");
    std::fs::write(&path, &sealed).expect("a payload file");
    let outer = json!({
        "hook_event_name": inner["hook_event_name"],
        "tool_name": inner["tool_name"],
        "guard_payload_ref": {
            "version": 1,
            "path": path.to_string_lossy(),
            "sha256": hex::encode(Sha256::digest(&sealed)),
            "encoding": "json",
            "encryption": "aes-256-gcm",
            "key": Base64UrlUnpadded::encode_string(&KEY),
            "nonce": Base64UrlUnpadded::encode_string(&NONCE),
            "serialized_chars": 1,
        }
    });
    (directory, outer)
}

fn inner() -> Value {
    json!({
        "hook_event_name": "PostToolUse",
        "tool_name": "bash",
        "tool_input": {"command": "node --help"},
        "tool_response": "Usage: node [options] ".repeat(2000),
    })
}

#[test]
fn a_written_reference_resolves_to_its_inline_payload() {
    let (_directory, outer) = written_reference(&inner());
    assert_eq!(resolve(&outer, &std::env::temp_dir()).unwrap(), inner());
}

#[test]
fn a_reference_whose_file_changed_is_refused() {
    let (_directory, mut outer) = written_reference(&inner());
    outer["guard_payload_ref"]["sha256"] = json!("0".repeat(64));
    assert_eq!(
        resolve(&outer, &std::env::temp_dir()).unwrap_err(),
        "native_hook_payload_ref_digest_mismatch"
    );
}

#[test]
fn a_reference_under_the_wrong_key_is_refused() {
    let (_directory, mut outer) = written_reference(&inner());
    outer["guard_payload_ref"]["key"] = json!(Base64UrlUnpadded::encode_string(&[1; 32]));
    assert_eq!(
        resolve(&outer, &std::env::temp_dir()).unwrap_err(),
        "native_hook_payload_ref_decrypt_failed"
    );
}

#[test]
fn a_reference_that_disagrees_with_its_envelope_is_refused() {
    let (_directory, mut outer) = written_reference(&inner());
    outer["tool_name"] = json!("write");
    assert_eq!(
        resolve(&outer, &std::env::temp_dir()).unwrap_err(),
        "native_hook_payload_ref_mismatch"
    );
}

#[test]
fn a_reference_outside_a_payload_directory_is_refused() {
    let (directory, mut outer) = written_reference(&inner());
    let elsewhere = TempDir::new().expect("a directory");
    let moved = elsewhere.path().join("payload.json");
    std::fs::copy(directory.path().join("payload.json"), &moved).expect("a copy");
    outer["guard_payload_ref"]["path"] = json!(moved.to_string_lossy());
    assert_eq!(
        resolve(&outer, &std::env::temp_dir()).unwrap_err(),
        "native_hook_payload_ref_untrusted"
    );
}

#[test]
fn a_pipe_swapped_in_after_the_path_check_is_refused_without_waiting() {
    let directory = TempDir::new().expect("a directory");
    let path = directory.path().join("payload.json");
    nix::unistd::mkfifo(
        &path,
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .expect("a pipe");
    // A blocking open would wait here for a writer that never comes.
    assert!(open_regular(&path).is_err());
}

#[test]
fn a_reference_with_a_short_key_or_nonce_is_refused() {
    for (field, bytes) in [("key", 16), ("nonce", 8)] {
        let (_directory, mut outer) = written_reference(&inner());
        outer["guard_payload_ref"][field] =
            json!(Base64UrlUnpadded::encode_string(&vec![1; bytes]));
        assert_eq!(
            resolve(&outer, &std::env::temp_dir()).unwrap_err(),
            INVALID,
            "{field}"
        );
    }
}

#[test]
fn a_reference_may_describe_a_read_file_but_not_another_reference() {
    let mut read = inner();
    read["guard_source_ref"] = json!({"version": 1, "path": "notes.md"});
    let (_directory, outer) = written_reference(&read);
    assert_eq!(resolve(&outer, &std::env::temp_dir()).unwrap(), read);

    let mut nested = inner();
    nested["guard_payload_ref"] = json!({"version": 1});
    let (_directory, outer) = written_reference(&nested);
    assert_eq!(
        resolve(&outer, &std::env::temp_dir()).unwrap_err(),
        "native_hook_payload_ref_payload_invalid"
    );
}
