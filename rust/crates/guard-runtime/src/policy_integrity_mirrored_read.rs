//! Read a provisioned Linux mirrored policy-integrity key without modifying
//! the encrypted vault, the desktop keyring or native generation state.

use std::io::ErrorKind;
use std::path::Path;
use std::time::Instant;

use crate::encrypted_secret_store::EncryptedFileSecretStore;

use super::{
    build_scoped_secret_ref, decode_material, PolicyIntegrityMaterial, FALLBACK_PREFERENCE_PREFIX,
    POLICY_INTEGRITY_KEY_REF,
};

const NATIVE_AUTHORITY_FILES: [&str; 4] = [
    "command-control-authority.v1.json",
    "policy-verifier.key",
    "policy-snapshot-v3.json",
    "policy-snapshot-generation-floor.json",
];

/// Read the established Linux policy key within the caller's hook deadline.
#[cfg(target_os = "linux")]
pub(crate) fn existing_material(
    guard_home: &Path,
    deadline: Instant,
) -> Option<PolicyIntegrityMaterial> {
    existing_with_primary(guard_home, deadline, super::key_mint::read_mirrored_key)
}

fn existing_with_primary(
    guard_home: &Path,
    deadline: Instant,
    read_primary: impl FnOnce(&str, Instant) -> Result<Option<String>, ()>,
) -> Option<PolicyIntegrityMaterial> {
    if Instant::now() >= deadline {
        return None;
    }
    let home = guard_home.canonicalize().ok()?;
    let mut vault = EncryptedFileSecretStore::new(&home);
    let key_ref = build_scoped_secret_ref(POLICY_INTEGRITY_KEY_REF, &home);
    let preference_ref = format!("{FALLBACK_PREFERENCE_PREFIX}{key_ref}");
    let vault_preferred = vault.get_existing_authenticated(&preference_ref).as_deref() == Some("1");
    let primary = if vault_preferred {
        None
    } else {
        read_primary(&key_ref, deadline).ok()?
    };
    if Instant::now() >= deadline {
        return None;
    }
    let mut vault = EncryptedFileSecretStore::new(&home);
    let fallback = vault.get_existing_authenticated(&key_ref);
    if (vault.get_existing_authenticated(&preference_ref).as_deref() == Some("1"))
        != vault_preferred
    {
        return None;
    }

    let verifier = native_verifier(&home).ok()?;
    let material = select(
        &key_ref,
        primary.as_deref(),
        fallback.as_deref(),
        verifier.as_ref(),
    )?;
    (Instant::now() < deadline).then_some(material)
}

/// An unarmed home has no native binding yet. Once a native authority file
/// exists, require its retained marker, verifier and floors to agree.
fn native_verifier(home: &Path) -> Result<Option<[u8; 32]>, ()> {
    let state = home.join("native-runtime");
    match state.symlink_metadata() {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Ok(metadata) if metadata.is_dir() => {}
        _ => return Err(()),
    }
    if NATIVE_AUTHORITY_FILES.iter().all(|name| {
        state
            .join(name)
            .symlink_metadata()
            .is_err_and(|error| error.kind() == ErrorKind::NotFound)
    }) {
        return Ok(None);
    }
    crate::policy_store::validate_private_directory(&state).map_err(|_| ())?;
    let verifier = crate::policy_store::read_verifier_key(&state).map_err(|_| ())?;
    crate::extension_control_authority_op::authenticate_command_marker(&state, &verifier)
        .map_err(|_| ())?;
    crate::policy_store::authenticate_retained_floors(&state, &verifier).map_err(|_| ())?;
    let current = crate::policy_store::read_verifier_key(&state).map_err(|_| ())?;
    crate::constant_time_eq(&current, &verifier)
        .then_some(Some(verifier))
        .ok_or(())
}

fn select(
    key_ref: &str,
    primary: Option<&str>,
    fallback: Option<&str>,
    verifier: Option<&[u8; 32]>,
) -> Option<PolicyIntegrityMaterial> {
    let primary = primary.map(|encoded| decode_material(key_ref, encoded));
    let fallback = fallback.map(|encoded| decode_material(key_ref, encoded));
    if verifier.is_none() && (matches!(primary, Some(None)) || matches!(fallback, Some(None))) {
        return None;
    }
    let matches = |material: &PolicyIntegrityMaterial| {
        verifier.is_none_or(|expected| {
            crate::constant_time_eq(
                &guard_policy_snapshot::derive_verifier_key(&material.raw_key),
                expected,
            )
        })
    };
    let primary = primary.flatten().filter(matches);
    let fallback = fallback.flatten().filter(matches);
    match (primary, fallback) {
        (Some(primary), Some(fallback)) => {
            crate::constant_time_eq(&primary.raw_key, &fallback.raw_key).then_some(primary)
        }
        (candidate, None) | (None, candidate) => candidate,
    }
}

#[cfg(test)]
#[path = "policy_integrity_mirrored_read_tests.rs"]
mod tests;
