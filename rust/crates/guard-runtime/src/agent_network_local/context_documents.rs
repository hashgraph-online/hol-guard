//! Portable evidence is sealed before it leaves its authoring endpoint.
use super::broker::profiles::{SenderSelection, SenderSnapshot};
use super::mls_lifecycle::encode;
use super::*;
use crate::agent_network_crypto::{open, seal, NONCE_BYTES};
use crate::agent_network_mls::LocalMlsGroup;
use guard_context_assistance::ContextDocument;
use guard_contracts::{AgentNetworkContextDeliveryV1, AGENT_NETWORK_CONTEXT_PACKAGE_SCHEMA_V1};

pub(super) const DOCUMENT_BYTES: usize = 32 * 1024;
const DOCUMENTS_LIMIT: usize = 32;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ContextDocumentDraft {
    pub(super) sender: Option<SenderSelection>,
    pub(super) recipient_key_id: String,
    package_id: String,
    disclosure_class: String,
    expires_at: String,
    documents: Vec<ContextDocument>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NamedContext<T> {
    sender_v1: SenderSnapshot,
    documents: T,
}

impl Drop for ContextDocumentDraft {
    fn drop(&mut self) {
        for document in &mut self.documents {
            document.text.zeroize();
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Introduction {
    #[serde(default)]
    pub(super) task_coordination: bool,
    #[serde(skip)]
    pub(super) task_introductions: bool,
    #[serde(skip)]
    pub(super) written_replies: bool,
    #[serde(skip)]
    pub(super) reciprocal: Option<String>,
    pub(super) link: String,
    pub(super) can_ask: bool,
    pub(super) can_receive: bool,
    pub(super) name: String,
    pub(super) project: String,
    pub(super) key_id: String,
    pub(super) address: String,
}

impl ContextDocumentDraft {
    pub(super) fn authorized_introduction(
        &self,
        state: &State,
        network_id: &str,
        group: &LocalMlsGroup,
    ) -> bool {
        if self.disclosure_class == "peer-release-v1" {
            let Some(ticket) = self.package_id.strip_prefix("decision-") else {
                return false;
            };
            return matches!(self.documents.as_slice(), [doc] if doc.id == "context-note"
                && matches!(doc.text.as_str(), "allow" | "decline"))
                && guard_command::agent_network_transport::is_uuid(ticket)
                && state.context_proposals.iter().any(|p| {
                    p.package.package_id == ticket
                        && p.package.disclosure_class == "peer-review-v1"
                        && p.package.expires_at == self.expires_at
                        && p.state == "quarantined"
                        && p.verified_source.as_ref().is_some_and(|source| {
                            source.network_id == network_id
                                && source.sender_key_id == self.recipient_key_id
                                && source.relay_envelope_digest.is_some()
                        })
                        && p.relay_receipt.as_ref().is_some_and(|receipt| {
                            receipt.received_epoch == Some(group.current_epoch())
                                && receipt.same_owner_sender.is_some()
                        })
                });
        }
        if self.disclosure_class != "cluster-peer-v1" {
            return true;
        }
        let doc = match self.documents.as_slice() {
            [doc] if doc.id != "permission-with-writing" => doc,
            [doc, other]
                if doc.id == "permission-with-writing"
                    && other.id == "reciprocal"
                    && other.text != self.package_id
                    && guard_command::agent_network_transport::is_uuid(&other.text) =>
            {
                doc
            }
            _ => return false,
        };
        let Ok(peer) = serde_json::from_str::<Introduction>(&doc.text) else {
            return false;
        };
        let Some(network) = state.networks.iter().find(|n| n.network_id == network_id) else {
            return false;
        };
        let Some(routes) = &network.membership_routing else {
            return false;
        };
        let recipients = routes.context_recipients(true);
        let eligible = |id: &str| {
            recipients.iter().find(|r| {
                r["key_id"] == id
                    && r["owner_questions"] == true
                    && r["local_label"].as_str().is_some_and(|s| !s.is_empty())
            })
        };
        let (Some(target), Some(other)) =
            (eligible(&self.recipient_key_id), eligible(&peer.key_id))
        else {
            return false;
        };
        super::mls_lifecycle::owner_signer(state, network).is_ok()
            && group.contains_peer(peer.key_id.as_bytes())
            && self.recipient_key_id != peer.key_id
            && target["uaid"] != other["uaid"]
            && other["uaid"] == peer.address
            && other["local_label"] == peer.name
            && (peer.can_ask || peer.can_receive)
            && guard_command::agent_network_transport::is_uuid(&peer.link)
            && guard_command::agent_network_transport::is_uuid(&self.package_id)
    }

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

pub(super) fn document_id(source: &str, name: &str) -> String {
    format!(
        "{source}:{}",
        hex::encode(&Sha256::digest(name.as_bytes())[..16])
    )
}

pub(super) fn prepare(
    network: &str,
    mut draft: ContextDocumentDraft,
    group: &LocalMlsGroup,
    sender: Option<SenderSnapshot>,
) -> Result<AgentNetworkContextDeliveryV1, &'static str> {
    if draft.sender.is_some() != sender.is_some() {
        return Err("network_selection_changed");
    }
    source_digest(&draft.documents)?;
    let source = workspace_source(network, &draft.package_id);
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(100);
    let names = sender.iter().map(|profile| &profile.name);
    for text in names.chain(draft.documents.iter().map(|document| &document.text)) {
        let scan = guard_scanner::scan_text(text, true, false, DOCUMENT_BYTES, Some(deadline));
        if scan.budget_exhausted || scan.bytes_scanned != text.len() || !scan.matches.is_empty() {
            return Err("network_context_disclosure_blocked");
        }
    }
    for document in &mut draft.documents {
        document.id = document_id(&source, &document.id);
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
    // Preserve the original array encoding for unnamed messages and old peers.
    let encoded = match sender {
        None => serde_json::to_vec(&draft.documents),
        Some(sender_v1) => serde_json::to_vec(&NamedContext {
            sender_v1,
            documents: &draft.documents,
        }),
    };
    let material = Zeroizing::new(encoded.map_err(|_| "network_context_documents_invalid")?);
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
    let (mut documents, _) = open_documents(&source.network_id, recipient, package, key)?;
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
) -> Result<(Vec<ContextDocument>, Option<SenderSnapshot>), &'static str> {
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
    let invalid = "network_context_documents_invalid";
    let (mut documents, sender) = if plaintext.first() == Some(&b'{') {
        let mut named: NamedContext<Vec<ContextDocument>> =
            serde_json::from_slice(&plaintext).map_err(|_| invalid)?;
        if !named.sender_v1.valid() {
            for document in &mut named.documents {
                document.text.zeroize();
            }
            return Err(invalid);
        }
        (named.documents, Some(named.sender_v1))
    } else {
        (
            serde_json::from_slice(&plaintext).map_err(|_| invalid)?,
            None,
        )
    };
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
    Ok((documents, sender))
}

#[test]
fn named_context_binds_the_original_profile_to_the_signed_delivery() {
    use crate::agent_network_mls::{join_group_from_serialized, LocalMlsMember};
    let (network, sender, target) = ("team", "owner", "recipient");
    let mut owner = LocalMlsMember::new(sender.as_bytes())
        .unwrap()
        .create_group(network.as_bytes())
        .unwrap();
    let recipient = LocalMlsMember::new(target.as_bytes()).unwrap();
    let welcome = owner
        .add_member(recipient.key_package().unwrap().key_package())
        .unwrap();
    let peer = join_group_from_serialized(
        recipient,
        &welcome,
        network.as_bytes(),
        &owner.serialized_ratchet_tree().unwrap(),
    )
    .unwrap();
    let draft = serde_json::from_value(json!({
        "recipient_key_id":target, "package_id":"named-context", "disclosure_class":"summary",
        "expires_at":"2099-01-01T00:00:00Z",
        "documents":[{"id":"draft","text":"Review notes","start_line":1}],
        "sender":{"name":"River","profile_id":"ab58bd48-df58-4521-8d86-3b99b618a950","scope":"local"}
    })).unwrap();
    let snapshot =
        serde_json::from_value(json!({"name":"River","profile_tag":"a".repeat(64)})).unwrap();
    let delivery = prepare(network, draft, &owner, Some(snapshot)).unwrap();
    let encoded = serde_json::to_string(&delivery).unwrap();
    assert!(
        !encoded.contains("\"River\"")
            && !encoded.contains("ab58bd48")
            && !encoded.contains("profile_tag")
    );
    let key = ContextContentKey(delivery.content_key.unwrap());
    let source = VerifiedContextSource {
        network_id: network.into(),
        sender_key_id: sender.into(),
        ciphertext_digest: String::new(),
        relay_envelope_digest: None,
    };
    let mut package = delivery.package;
    verify(&peer, &source, target, &package, &key).unwrap();
    let (docs, name) = open_documents(network, target, &package, &key).unwrap();
    assert_eq!(docs.len(), 1);
    assert_eq!(docs[0].text, "Review notes");
    assert_eq!(json!(name)["name"], "River");
    assert!(verify(&peer, &source, "other-member", &package, &key).is_err());
    package.ciphertext.push('A');
    assert!(verify(&peer, &source, target, &package, &key).is_err());
}
