//! One pure resident ownership path for draft validation and canonical digest.
//! The old individual operations remain compatible for previous installed peers.

use guard_contracts::{ExtensionControlPayloadV1, ExtensionControlQueryV1};

use crate::extension_control_mutation_op::validate;
use crate::extension_control_op::typed_layers;
use crate::extension_control_proof::{mutation_digest, Mutation};

pub(crate) fn prepare(
    query: &ExtensionControlQueryV1,
) -> Result<ExtensionControlPayloadV1, String> {
    let ExtensionControlQueryV1::MutationPrepare {
        registry,
        catalog_digest,
        requested_catalog_digest,
        current_layers,
        layers,
        previous_revision,
        actor_id,
        idempotency_key,
        nonce,
    } = query
    else {
        return Err("native_extension_control_payload_invalid".to_owned());
    };
    // Preserve the original first-step refusal before any digest validation.
    let ExtensionControlPayloadV1::MutationValidate { refusal, layers } = validate(
        registry,
        catalog_digest,
        requested_catalog_digest,
        current_layers,
        layers,
    )?
    else {
        return Err("native_extension_control_payload_invalid".to_owned());
    };
    let digest = if refusal.is_some() {
        None
    } else {
        let typed = typed_layers(&layers)?;
        Some(mutation_digest(&Mutation {
            previous_revision: *previous_revision,
            catalog_digest: requested_catalog_digest,
            layers: &typed,
            actor_id,
            idempotency_key,
            nonce,
        })?)
    };
    Ok(ExtensionControlPayloadV1::MutationPrepare {
        refusal,
        layers,
        digest,
    })
}

#[cfg(test)]
#[path = "extension_control_mutation_prepare_tests.rs"]
mod tests;
