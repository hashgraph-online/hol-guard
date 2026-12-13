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

impl ContextDocumentDraft {
    pub(super) fn relay_expiry(&self, epoch: u64) -> Option<&str> {
        if self.disclosure_class == "work-request-v1" {
            let deadline = super::work::offer_deadline(&self.documents, &self.package_id, epoch)?;
            if deadline != self.expires_at {
                return None;
            }
        }
        Some(&self.expires_at)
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
                || !guard_context_assistance::context_document_text_allowed(&document.text)
                || document.text.trim().is_empty()
                || document.start_line == 0
                || !document
                    .id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_:-".contains(&byte))
        })
    {
        return Err("network_context_documents_invalid");
    }
    let ids = documents
        .iter()
        .map(|document| &document.id)
        .collect::<std::collections::BTreeSet<_>>();
    if ids.len() != documents.len() {
        return Err("network_context_documents_invalid");
    }
    let mut exact = documents
        .iter()
        .map(|d| (&d.id, &d.text, d.start_line))
        .collect::<Vec<_>>();
    exact.sort_unstable_by_key(|(id, _, _)| *id);
    let canonical = Zeroizing::new(
        serde_json::to_vec(&exact).map_err(|_| "network_context_documents_invalid")?,
    );
    let mut hash = Sha256::new();
    hash.update(b"guard-agent-network-context-source/v1\0");
    hash.update(&*canonical);
    Ok(hex::encode(hash.finalize()))
}

#[cfg(test)]
#[test]
fn evidence_rejects_text_the_workspace_cannot_install() {
    let mut document = ContextDocument {
        id: "sample".into(),
        text: "first\u{c}second".into(),
        start_line: 1,
    };
    assert_eq!(
        source_digest(&[document.clone()]),
        Err("network_context_documents_invalid")
    );
    document.text = "first\nsecond\tthird".into();
    assert!(source_digest(&[document]).is_ok());
}

pub(super) fn workspace_source(network: &str, package_id: &str) -> String {
    let digest = Sha256::digest([network.as_bytes(), b"\0", package_id.as_bytes()].concat());
    format!("network:{}", hex::encode(digest))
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
    mut draft: ContextDocumentDraft,
    group: &LocalMlsGroup,
) -> Result<AgentNetworkContextDeliveryV1, &'static str> {
    source_digest(&draft.documents)?;
    let source = workspace_source(network, &draft.package_id);
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(100);
    for document in &mut draft.documents {
        let scan =
            guard_scanner::scan_text(&document.text, true, false, DOCUMENT_BYTES, Some(deadline));
        if scan.budget_exhausted
            || scan.bytes_scanned != document.text.len()
            || !scan.matches.is_empty()
        {
            return Err("network_context_disclosure_blocked");
        }
        document.id = format!(
            "{source}:{}",
            hex::encode(&Sha256::digest(document.id.as_bytes())[..16])
        );
    }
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

pub(super) fn open_documents(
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
    let namespace = format!("{}:", workspace_source(network, &package.package_id));
    if documents.iter().any(|document| {
        document.id.strip_prefix(&namespace).is_none_or(|id| {
            id.len() != 32
                || !id
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
    }) || source_digest(&documents).as_deref() != Ok(package.source_digest.as_str())
    {
        for document in &mut documents {
            document.text.zeroize();
        }
        return Err("network_context_source_digest_mismatch");
    }
    Ok(documents)
}
