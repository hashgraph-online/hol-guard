//! Portable evidence is sealed before it leaves its authoring endpoint.
use super::mls_lifecycle::encode;
use super::*;
use crate::agent_network_crypto::{open, seal, NONCE_BYTES};
use crate::agent_network_mls::LocalMlsGroup;
use guard_context_assistance::ContextDocument;
use guard_contracts::{AgentNetworkContextDeliveryV1, AGENT_NETWORK_CONTEXT_PACKAGE_SCHEMA_V1};

const DOCUMENT_BYTES: usize = 32 * 1024;
const DOCUMENTS_LIMIT: usize = 32;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ContextDocumentDraft {
    pub(super) recipient_key_id: String,
    package_id: String,
    disclosure_class: String,
    expires_at: String,
    documents: Vec<ContextDocument>,
}

impl Drop for ContextDocumentDraft {
    fn drop(&mut self) {
        for document in &mut self.documents {
            document.text.zeroize();
        }
    }
}

fn source_digest(documents: &[ContextDocument]) -> Result<String, &'static str> {
    let bytes = documents
        .iter()
        .map(|document| document.text.len())
        .sum::<usize>();
    if documents.is_empty()
        || documents.len() > DOCUMENTS_LIMIT
        || bytes > DOCUMENT_BYTES
        || documents.iter().any(|document| {
            document.id.is_empty()
                || document.id.len() > 128
                || document.text.is_empty()
                || document.start_line == 0
                || !document
                    .id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_:-".contains(&byte))
        })
    {
        return Err("network_context_documents_invalid");
    }
    let exact = documents
        .iter()
        .map(|d| (&d.id, &d.text, d.start_line))
        .collect::<Vec<_>>();
    let canonical = Zeroizing::new(
        serde_json::to_vec(&exact).map_err(|_| "network_context_documents_invalid")?,
    );
    let mut hash = Sha256::new();
    hash.update(b"guard-agent-network-context-source/v1\0");
    hash.update(&*canonical);
    Ok(hex::encode(hash.finalize()))
}

fn aad(
    network: &str,
    recipient: &str,
    package: &AgentNetworkContextPackageV1,
) -> Result<Vec<u8>, &'static str> {
    serde_json::to_vec(&(
        "guard-network-sealed-context/v1",
        network,
        recipient,
        &package.package_id,
        &package.source_digest,
        package.revision,
        &package.disclosure_class,
        &package.expires_at,
    ))
    .map_err(|_| "network_context_package_invalid")
}

fn signable(
    network: &str,
    recipient: &str,
    package: &AgentNetworkContextPackageV1,
) -> Result<Vec<u8>, &'static str> {
    let mut value = b"guard-network-sealed-context-provenance/v1\0".to_vec();
    value.extend(aad(network, recipient, package)?);
    value.extend(Sha256::digest(package.ciphertext.as_bytes()));
    Ok(value)
}

pub(super) fn prepare(
    network: &str,
    draft: ContextDocumentDraft,
    group: &LocalMlsGroup,
) -> Result<AgentNetworkContextDeliveryV1, &'static str> {
    let mut key = Zeroizing::new([0; 32]);
    let mut nonce = [0; NONCE_BYTES];
    getrandom::fill(&mut *key).map_err(|_| "network_random_unavailable")?;
    getrandom::fill(&mut nonce).map_err(|_| "network_random_unavailable")?;
    let mut package = AgentNetworkContextPackageV1 {
        schema_version: AGENT_NETWORK_CONTEXT_PACKAGE_SCHEMA_V1.into(),
        package_id: draft.package_id.clone(),
        source_digest: source_digest(&draft.documents)?,
        revision: 1,
        disclosure_class: draft.disclosure_class.clone(),
        expires_at: draft.expires_at.clone(),
        ciphertext: String::new(),
        provenance_signature: String::new(),
    };
    let material = Zeroizing::new(
        serde_json::to_vec(&draft.documents).map_err(|_| "network_context_documents_invalid")?,
    );
    let ciphertext = seal(
        &key,
        &material,
        &aad(network, &draft.recipient_key_id, &package)?,
        nonce,
    )?;
    let mut packed = nonce.to_vec();
    packed.extend(ciphertext);
    package.ciphertext = encode(&packed);
    package.provenance_signature = encode(
        &group
            .sign_context_envelope(&signable(network, &draft.recipient_key_id, &package)?)
            .map_err(|_| "network_context_signature_failed")?,
    );
    package.validate()?;
    if !super::context::context_is_current(&package, chrono::Utc::now()) {
        return Err("network_context_package_expired");
    }
    Ok(AgentNetworkContextDeliveryV1 {
        recipient_key_id: draft.recipient_key_id.clone(),
        package,
        content_key: Some(encode(key.as_ref())),
    })
}

pub(super) fn verify(
    group: &LocalMlsGroup,
    source: &VerifiedContextSource,
    recipient: &str,
    package: &AgentNetworkContextPackageV1,
    key: &ContextContentKey,
) -> Result<(), &'static str> {
    let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&package.provenance_signature)
        .map_err(|_| "network_context_signature_invalid")?;
    if !group.verify_peer_signature(
        source.sender_key_id.as_bytes(),
        &signable(&source.network_id, recipient, package)?,
        &signature,
    ) {
        return Err("network_context_signature_invalid");
    }
    let mut documents = open_documents(&source.network_id, recipient, package, key)?;
    for document in &mut documents {
        document.text.zeroize();
    }
    Ok(())
}

fn open_documents(
    network: &str,
    recipient: &str,
    package: &AgentNetworkContextPackageV1,
    key: &ContextContentKey,
) -> Result<Vec<ContextDocument>, &'static str> {
    let codec = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let mut decoded = Zeroizing::new(
        codec
            .decode(&key.0)
            .map_err(|_| "network_context_key_invalid")?,
    );
    let key = Zeroizing::new(
        <[u8; 32]>::try_from(decoded.as_slice()).map_err(|_| "network_context_key_invalid")?,
    );
    decoded.zeroize();
    let bytes = codec
        .decode(&package.ciphertext)
        .map_err(|_| "network_context_ciphertext_invalid")?;
    let (nonce, ciphertext) = bytes
        .split_at_checked(NONCE_BYTES)
        .ok_or("network_context_ciphertext_invalid")?;
    let nonce = nonce
        .try_into()
        .map_err(|_| "network_context_ciphertext_invalid")?;
    let plaintext = open(&key, ciphertext, &aad(network, recipient, package)?, nonce)?;
    let mut documents: Vec<ContextDocument> =
        serde_json::from_slice(&plaintext).map_err(|_| "network_context_documents_invalid")?;
    if source_digest(&documents).as_deref() != Ok(package.source_digest.as_str()) {
        for document in &mut documents {
            document.text.zeroize();
        }
        return Err("network_context_source_digest_mismatch");
    }
    Ok(documents)
}
