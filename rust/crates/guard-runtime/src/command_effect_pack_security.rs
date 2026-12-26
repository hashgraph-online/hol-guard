//! The active pack security a host caller cannot name in its control snapshot.

use guard_contracts::NativeCommandControlBindingV1;

/// Name the admitted pack security in a snapshot that names none.
///
/// The security state of the active packs is part of the effective digest, but
/// only the policy publisher knows it. A host caller builds its snapshot from
/// the saved permissions, so on a device with an active signed pack its digest
/// could never equal the admitted one. The digest is recomputed over the
/// caller's own content: the comparison that follows still refuses a snapshot
/// whose health, revisions or layers differ from the admitted ones.
pub(crate) fn adopt_admitted(
    binding: &mut NativeCommandControlBindingV1,
    admitted: &NativeCommandControlBindingV1,
) -> Result<(), String> {
    if binding.active_security_digest.is_none() && admitted.active_security_digest.is_some() {
        binding
            .active_security_digest
            .clone_from(&admitted.active_security_digest);
        binding.effective_digest = binding.compute_effective_digest().map_err(str::to_owned)?;
    }
    Ok(())
}
