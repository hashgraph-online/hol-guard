//! Organization rules that release a held effect on an unattended host
//! (GSR-T077, GSB-T125, PRD 9.5).
//!
//! A rule is read from `organization-effect-rules-v1.json` in the Guard home
//! and trusted only for what its signature proves: an administrator signed
//! it with a key the machine's managed policy anchors, and the private half
//! of that key is never on this host. The file itself needs no protection a
//! contained run could lack: an agent that rewrites it breaks the signature
//! and releases nothing, and one that deletes it only refuses more.
//!
//! The decision is `guard_policy_bundle::organization_rules::release`. This
//! module supplies the file, the anchored keys and the clock, and records
//! which rule released the effect before the effect is released, so a store
//! that cannot record the release refuses it.

use std::io::Read;
use std::path::Path;

use guard_command::local_supply_chain::Timestamp;
use guard_contracts::{EffectBindingV1, EffectRegistry, EffectTier};
use guard_policy_bundle::keys::{load_keys, Key};
use guard_policy_bundle::organization_rules::{release, RuleRelease, MAX_DOCUMENT_BYTES};
use rusqlite::Connection;
use serde_json::json;

use crate::managed_policy_load::{load_managed_policy, ManagedPolicySource, ManagedPolicyStatus};

/// The signed rules' file name inside the Guard home.
pub(crate) const RULES_FILE: &str = "organization-effect-rules-v1.json";
/// The audit event naming the rule that released an effect.
pub(crate) const EVENT: &str = "effect.released_by_organization_rule";

/// The administrator keys the machine's managed policy anchors. A machine
/// with no managed policy anchors none, so no rule verifies there.
///
/// The keyring is one workspace's: `load_keys` with a wrapper refuses any key
/// whose workspace differs from the wrapper's (`key_workspace_mismatch`), and
/// `release` requires the signed payload's workspace to equal the signing
/// key's. A rule therefore releases only for the workspace this machine is
/// enrolled in; a rule signed for another workspace has no anchored key.
pub(crate) fn anchored_keys() -> Vec<Key> {
    let source = ManagedPolicySource {
        write_cache: false,
        ..ManagedPolicySource::native()
    };
    let state = load_managed_policy(&source);
    if state.status != ManagedPolicyStatus::Active {
        return Vec::new();
    }
    state
        .policy
        .and_then(|policy| policy.policy_bundle_keyring)
        .and_then(|keyring| load_keys(&keyring, true).ok())
        .unwrap_or_default()
}

/// The rule that releases `binding`, recorded as the release's audit event,
/// or `None` when no verified rule covers it or the release cannot be
/// recorded. `now` is seconds since the epoch.
pub(crate) fn released_by_rule(
    connection: &Connection,
    guard_home: &Path,
    anchored: &[Key],
    binding: &EffectBindingV1,
    tier: EffectTier,
    now: f64,
) -> Option<RuleRelease> {
    let document = read_document(guard_home)?;
    let released = release(
        &document,
        anchored,
        EffectRegistry::built_in(),
        binding,
        tier,
        now,
    )
    .ok()?;
    record(connection, &released, binding).ok()?;
    Some(released)
}

/// The signed document, when it is a regular file within its size bound.
///
/// The file is opened without following a link and without waiting for a
/// writer, then judged by the handle it opened, so a named pipe swapped in
/// after a path check cannot stall a release that holds the storage lock.
fn read_document(guard_home: &Path) -> Option<Vec<u8>> {
    let file = open_regular(&guard_home.join(RULES_FILE))?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_DOCUMENT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    Some(bytes)
}

#[cfg(unix)]
fn open_regular(path: &Path) -> Option<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;

    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .ok()
}

/// Windows has no `O_NOFOLLOW`. `FILE_FLAG_OPEN_REPARSE_POINT` opens a final
/// link or junction itself instead of its target, and the opened handle's
/// attributes then say it is one, so a link swapped in after any earlier check
/// is refused on the handle rather than followed.
#[cfg(windows)]
fn open_regular(path: &Path) -> Option<std::fs::File> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .ok()?;
    if file.metadata().ok()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return None;
    }
    Some(file)
}

/// No no-follow open exists elsewhere: nothing is read, so no rule releases.
#[cfg(not(any(unix, windows)))]
fn open_regular(_path: &Path) -> Option<std::fs::File> {
    None
}

/// The audit event names the rule and its signing key, and the class, key
/// and digest it released: identities only, never the effect's content.
fn record(
    connection: &Connection,
    released: &RuleRelease,
    binding: &EffectBindingV1,
) -> rusqlite::Result<()> {
    let payload = json!({
        "rule_id": released.rule_id,
        "signing_key_id": released.key_id,
        "effect_class": binding.class.as_str(),
        "effect_key": binding.key.as_str(),
        "effect_digest": binding.digest.as_str(),
    });
    connection.execute(
        "insert into guard_events (event_name, payload_json, occurred_at) values (?, ?, ?)",
        (EVENT, payload.to_string(), Timestamp::now_utc().isoformat()),
    )?;
    Ok(())
}

#[cfg(test)]
#[path = "guard_store_org_rules_tests.rs"]
mod tests;
