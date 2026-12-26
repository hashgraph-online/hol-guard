use super::*;
use crate::extension_control_op::evaluate_extension_control_request;
use guard_contracts::{
    ExtensionControlMutationExtensionV1, ExtensionControlMutationRegistryV1,
    ExtensionControlRequestV1, ExtensionControlResultV1, NativeExtensionControlLayerV1,
    NativeExtensionControlV1, EXTENSION_CONTROL_REQUEST_SCHEMA,
};

const ALIAS: &str = "command.example-alias";
const ID: &str = "command.example";
const REQUIRED: &str = "command.required";

fn registry() -> ExtensionControlMutationRegistryV1 {
    ExtensionControlMutationRegistryV1 {
        extensions: vec![
            ExtensionControlMutationExtensionV1 {
                extension_id: ID.to_owned(),
                aliases: vec![ALIAS.to_owned()],
                required: false,
            },
            ExtensionControlMutationExtensionV1 {
                extension_id: REQUIRED.to_owned(),
                aliases: vec![],
                required: true,
            },
        ],
        permissions: vec![],
        overlay: vec![],
    }
}

fn layer(kind: &str, target: &str) -> NativeExtensionControlLayerV1 {
    NativeExtensionControlLayerV1 {
        schema_version: "1.0.0".to_owned(),
        kind: kind.to_owned(),
        catalog_digest: "a".repeat(64),
        global_lockdown: false,
        controls: vec![NativeExtensionControlV1 {
            target_kind: "extension".to_owned(),
            target_id: target.to_owned(),
            state: "disabled".to_owned(),
        }],
    }
}

fn ask(query: ExtensionControlQueryV1) -> ExtensionControlResultV1 {
    let request = ExtensionControlRequestV1 {
        schema: EXTENSION_CONTROL_REQUEST_SCHEMA.to_owned(),
        request_id: "synthetic-prepare".to_owned(),
        query,
    };
    let encoded = evaluate_extension_control_request(&request).unwrap();
    let result: ExtensionControlResultV1 = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(result.request_id, request.request_id);
    assert!(result.request_sha256.starts_with("sha256:"));
    result
}

#[test]
fn accepted_alias_and_digest_match_the_two_original_wire_operations() {
    let draft = vec![layer("local-admin", ALIAS)];
    let registry = registry();
    let digest = "a".repeat(64);
    let old = ask(ExtensionControlQueryV1::MutationValidate {
        registry: registry.clone(),
        catalog_digest: digest.clone(),
        requested_catalog_digest: digest.clone(),
        current_layers: vec![],
        layers: draft.clone(),
    });
    let Some(ExtensionControlPayloadV1::MutationValidate {
        refusal: None,
        layers,
    }) = old.payload
    else {
        panic!("old validation did not accept")
    };
    assert_eq!(layers[0].controls[0].target_id, ID);
    let old_digest = ask(ExtensionControlQueryV1::MutationDigest {
        previous_revision: 3,
        catalog_digest: digest.clone(),
        layers: layers.clone(),
        actor_id: "fixture-actor".to_owned(),
        idempotency_key: "fixture-key".to_owned(),
        nonce: "fixture-nonce".to_owned(),
    });
    let Some(ExtensionControlPayloadV1::MutationDigest { digest: old_digest }) = old_digest.payload
    else {
        panic!("old digest did not answer")
    };
    let combined = ask(ExtensionControlQueryV1::MutationPrepare {
        registry,
        catalog_digest: digest.clone(),
        requested_catalog_digest: digest,
        current_layers: vec![],
        layers: draft,
        previous_revision: 3,
        actor_id: "fixture-actor".to_owned(),
        idempotency_key: "fixture-key".to_owned(),
        nonce: "fixture-nonce".to_owned(),
    });
    assert_eq!(
        combined.payload,
        Some(ExtensionControlPayloadV1::MutationPrepare {
            refusal: None,
            layers,
            digest: Some(old_digest),
        })
    );
}

#[test]
fn draft_refusals_win_before_invalid_digest_identity_or_revision() {
    let digest = "a".repeat(64);
    for (layers, current, requested) in [
        (
            vec![layer("local-admin", "command.unknown")],
            vec![],
            digest.clone(),
        ),
        (vec![layer("local-admin", REQUIRED)], vec![], digest.clone()),
        (vec![], vec![layer("signed-cloud", ID)], digest.clone()),
        (vec![layer("local-admin", ID)], vec![], "b".repeat(64)),
    ] {
        let old = ask(ExtensionControlQueryV1::MutationValidate {
            registry: registry(),
            catalog_digest: digest.clone(),
            requested_catalog_digest: requested.clone(),
            current_layers: current.clone(),
            layers: layers.clone(),
        });
        let Some(ExtensionControlPayloadV1::MutationValidate {
            refusal: Some(refusal),
            layers: old_layers,
        }) = old.payload
        else {
            panic!("old validation did not refuse")
        };
        assert!(old_layers.is_empty());
        let combined = ask(ExtensionControlQueryV1::MutationPrepare {
            registry: registry(),
            catalog_digest: digest.clone(),
            requested_catalog_digest: requested,
            current_layers: current,
            layers,
            previous_revision: -1,
            actor_id: String::new(),
            idempotency_key: String::new(),
            nonce: String::new(),
        });
        assert_eq!(
            combined.payload,
            Some(ExtensionControlPayloadV1::MutationPrepare {
                refusal: Some(refusal),
                layers: vec![],
                digest: None,
            })
        );
    }
}

#[test]
fn accepted_draft_propagates_identical_digest_error() {
    let digest = "a".repeat(64);
    for (revision, actor) in [(-1, "fixture-actor"), (3, "   ")] {
        let separate = ask(ExtensionControlQueryV1::MutationDigest {
            previous_revision: revision,
            catalog_digest: digest.clone(),
            layers: vec![layer("local-admin", ID)],
            actor_id: actor.to_owned(),
            idempotency_key: "fixture-key".to_owned(),
            nonce: "fixture-nonce".to_owned(),
        });
        let combined = ask(ExtensionControlQueryV1::MutationPrepare {
            registry: registry(),
            catalog_digest: digest.clone(),
            requested_catalog_digest: digest.clone(),
            current_layers: vec![],
            layers: vec![layer("local-admin", ALIAS)],
            previous_revision: revision,
            actor_id: actor.to_owned(),
            idempotency_key: "fixture-key".to_owned(),
            nonce: "fixture-nonce".to_owned(),
        });
        assert_eq!(
            (combined.status, combined.code, combined.payload),
            (separate.status, separate.code, separate.payload)
        );
    }
}
