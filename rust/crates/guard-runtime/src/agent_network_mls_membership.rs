//! MLS membership transitions and authenticated leaf identities.
use super::*;
use openmls::treesync::LeafNodeParameters;

impl LocalMlsGroup {
    #[allow(dead_code)]
    pub fn self_update(&mut self) -> Result<Vec<u8>, String> {
        self.require_active()?;
        let (commit, welcome, _) = self
            .group
            .self_update(
                &self.member.provider,
                &self.member.signer,
                LeafNodeParameters::default(),
            )
            .map_err(|error| format!("update MLS member: {error:?}"))?
            .into_contents();
        if welcome.is_some() {
            return Err("unexpected MLS Welcome during self update".to_string());
        }
        self.group
            .merge_pending_commit(&self.member.provider)
            .map_err(|error| format!("merge MLS update commit: {error:?}"))?;
        commit
            .tls_serialize_detached()
            .map_err(|error| format!("serialize MLS update commit: {error:?}"))
    }

    #[allow(dead_code)]
    pub fn remove_first_other_member(&mut self) -> Result<Vec<u8>, String> {
        self.require_active()?;
        let own_index = self.group.own_leaf_index();
        let index = self
            .group
            .members()
            .find(|member| member.index != own_index)
            .map(|member| member.index)
            .ok_or_else(|| "no other MLS member".to_string())?;
        let (commit, welcome, _) = self
            .group
            .remove_members(&self.member.provider, &self.member.signer, &[index])
            .map_err(|error| format!("remove MLS member: {error:?}"))?;
        if welcome.is_some() {
            return Err("unexpected MLS Welcome during removal".to_string());
        }
        self.group
            .merge_pending_commit(&self.member.provider)
            .map_err(|error| format!("merge MLS removal commit: {error:?}"))?;
        commit
            .tls_serialize_detached()
            .map_err(|error| format!("serialize MLS removal commit: {error:?}"))
    }

    pub fn remove_member_at(&mut self, member_index: u32) -> Result<Vec<u8>, String> {
        self.require_active()?;
        let index = LeafNodeIndex::new(member_index);
        if index == self.group.own_leaf_index()
            || !self.group.members().any(|member| member.index == index)
        {
            return Err("MLS member is not removable".to_string());
        }
        let (commit, welcome, _) = self
            .group
            .remove_members(&self.member.provider, &self.member.signer, &[index])
            .map_err(|error| format!("remove MLS member: {error:?}"))?;
        if welcome.is_some() {
            return Err("unexpected MLS Welcome during removal".to_string());
        }
        self.group
            .merge_pending_commit(&self.member.provider)
            .map_err(|error| format!("merge MLS removal commit: {error:?}"))?;
        commit
            .tls_serialize_detached()
            .map_err(|error| format!("serialize MLS removal commit: {error:?}"))
    }

    pub(crate) fn has_peer(&self) -> bool {
        self.group
            .members()
            .any(|member| member.index != self.group.own_leaf_index())
    }

    // Display a Cluster-specific comparison code without exposing credentials
    // or signing keys to the dashboard. A slot can be reused after removal.
    pub(crate) fn device_codes(&self) -> impl Iterator<Item = (u32, bool, String)> + '_ {
        use sha2::{Digest, Sha256};
        self.group.members().map(|member| {
            let digest = Sha256::new()
                .chain_update(b"guard-cluster-device-code/v1\0")
                .chain_update(self.group.group_id().as_slice())
                .chain_update(member.signature_key)
                .finalize();
            (
                member.index.u32(),
                member.index == self.group.own_leaf_index(),
                hex::encode(&digest[..12]),
            )
        })
    }

    pub(crate) fn peer_at(&self, index: u32) -> Option<Vec<u8>> {
        self.group
            .members()
            .find(|member| {
                member.index == LeafNodeIndex::new(index)
                    && member.index != self.group.own_leaf_index()
                    && member.credential.credential_type() == CredentialType::Basic
            })
            .map(|member| member.credential.serialized_content().to_vec())
    }

    pub(crate) fn contains_peer(&self, device_key_id: &[u8]) -> bool {
        self.group.is_active()
            && self.group.members().any(|member| {
                member.index != self.group.own_leaf_index()
                    && member.credential.credential_type() == CredentialType::Basic
                    && member.credential.serialized_content() == device_key_id
            })
    }

    pub(crate) fn verify_peer_signature(
        &self,
        device_key_id: &[u8],
        body: &[u8],
        signature: &[u8],
    ) -> bool {
        self.group.members().any(|member| {
            member.index != self.group.own_leaf_index()
                && member.credential.credential_type() == CredentialType::Basic
                && member.credential.serialized_content() == device_key_id
                && ring::signature::UnparsedPublicKey::new(
                    &ring::signature::ED25519,
                    member.signature_key,
                )
                .verify(body, signature)
                .is_ok()
        })
    }

    pub(crate) fn sign_context_envelope(&self, body: &[u8]) -> Result<Vec<u8>, String> {
        use openmls_traits::signatures::Signer;
        self.require_active()?;
        self.member
            .signer
            .sign(body)
            .map_err(|_| "MLS context envelope signature failed".to_string())
    }

    pub(crate) fn has_applied_commit(&self, serialized_commit: &[u8]) -> bool {
        self.seen_commits
            .iter()
            .any(|commit| commit == serialized_commit)
    }

    #[allow(dead_code)]
    pub fn apply_commit(&mut self, serialized_commit: &[u8]) -> Result<(), String> {
        self.require_active()?;
        if self.has_applied_commit(serialized_commit) {
            return Err("MLS commit was already applied".to_string());
        }
        let message = MlsMessageIn::tls_deserialize_exact(serialized_commit)
            .map_err(|error| format!("deserialize MLS commit: {error:?}"))?
            .try_into_protocol_message()
            .map_err(|error| format!("convert MLS commit: {error:?}"))?;
        let processed = match self.group.process_message(&self.member.provider, message) {
            Ok(processed) => processed,
            Err(error) => {
                self.fork_paused = true;
                return Err(format!("process MLS commit: {error:?}"));
            }
        };
        match processed.into_content() {
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                self.group
                    .merge_staged_commit(&self.member.provider, *staged)
                    .map_err(|error| {
                        self.fork_paused = true;
                        format!("merge staged MLS commit: {error:?}")
                    })?;
                if self.seen_commits.len() >= 256 {
                    self.seen_commits.remove(0);
                }
                self.seen_commits.push(serialized_commit.to_vec());
                Ok(())
            }
            _ => {
                self.fork_paused = true;
                Err("MLS payload was not a staged commit".to_string())
            }
        }
    }
}
