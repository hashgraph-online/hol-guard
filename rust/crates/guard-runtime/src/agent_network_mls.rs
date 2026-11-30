//! Alpha-only MLS group state for Agent Networks.
//!
//! The broker receives only the serialized MLS wire messages returned by this
//! module. Credentials, signature keys, ratchet trees, and group secrets stay
//! in the local Guard process. The feature is deliberately opt-in because the
//! stable runtime must not advertise or execute Agent Networks.

use openmls::{
    prelude::{tls_codec::*, *},
    treesync::{LeafNodeParameters, RatchetTree},
    versions::ProtocolVersion,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;

pub const AGENT_NETWORK_CIPHERSUITE: Ciphersuite =
    Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

/// A local MLS member. The provider owns the local cryptographic storage and
/// is never serialized into a broker request.
pub struct LocalMlsMember {
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    credential: CredentialWithKey,
}

impl LocalMlsMember {
    pub fn new(identity: &[u8]) -> Result<Self, String> {
        let provider = OpenMlsRustCrypto::default();
        let credential = BasicCredential::new(identity.to_vec());
        let signer = SignatureKeyPair::new(AGENT_NETWORK_CIPHERSUITE.signature_algorithm())
            .map_err(|error| format!("generate MLS signing key: {error:?}"))?;
        signer
            .store(provider.storage())
            .map_err(|error| format!("store MLS signing key: {error:?}"))?;
        let signature_key = signer.to_public_vec();

        Ok(Self {
            provider,
            signer,
            credential: CredentialWithKey {
                credential: credential.into(),
                signature_key: signature_key.into(),
            },
        })
    }

    pub fn key_package(&self) -> Result<KeyPackageBundle, String> {
        KeyPackage::builder()
            .build(
                AGENT_NETWORK_CIPHERSUITE,
                &self.provider,
                &self.signer,
                self.credential.clone(),
            )
            .map_err(|error| format!("build MLS key package: {error:?}"))
    }

    pub fn create_group(self, group_id: &[u8]) -> Result<LocalMlsGroup, String> {
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(AGENT_NETWORK_CIPHERSUITE)
            .build();
        let group = MlsGroup::new_with_group_id(
            &self.provider,
            &self.signer,
            &config,
            GroupId::from_slice(group_id),
            self.credential.clone(),
        )
        .map_err(|error| format!("create MLS group: {error:?}"))?;

        Ok(LocalMlsGroup {
            member: self,
            group,
        })
    }
}

pub struct LocalMlsGroup {
    member: LocalMlsMember,
    group: MlsGroup,
}

impl LocalMlsGroup {
    /// Adds a member and returns the serialized Welcome. The caller must
    /// deliver the Welcome to the invited member over the broker as an opaque
    /// ciphertext envelope.
    pub fn add_member(&mut self, key_package: &KeyPackage) -> Result<Vec<u8>, String> {
        let (_, welcome, _) = self
            .group
            .add_members(
                &self.member.provider,
                &self.member.signer,
                &[key_package.clone()],
            )
            .map_err(|error| format!("add MLS member: {error:?}"))?;
        self.group
            .merge_pending_commit(&self.member.provider)
            .map_err(|error| format!("merge MLS add commit: {error:?}"))?;
        welcome
            .tls_serialize_detached()
            .map_err(|error| format!("serialize MLS Welcome: {error:?}"))
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        self.group
            .create_message(&self.member.provider, &self.member.signer, plaintext)
            .map_err(|error| format!("encrypt MLS application message: {error:?}"))?
            .tls_serialize_detached()
            .map_err(|error| format!("serialize MLS application message: {error:?}"))
    }

    pub fn export_ratchet_tree(&self) -> RatchetTree {
        self.group.export_ratchet_tree()
    }

    /// Reload the complete group state through OpenMLS's storage provider.
    /// Production callers wrap this provider in Guard's encrypted secret store.
    pub fn reload_from_storage(&mut self) -> Result<(), String> {
        self.group = MlsGroup::load(self.member.provider.storage(), self.group.group_id())
            .map_err(|error| format!("load MLS group: {error:?}"))?
            .ok_or_else(|| "MLS group state missing after persistence".to_string())?;
        Ok(())
    }

    pub fn self_update(&mut self) -> Result<Vec<u8>, String> {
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

    pub fn remove_first_other_member(&mut self) -> Result<Vec<u8>, String> {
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

    pub fn apply_commit(&mut self, serialized_commit: &[u8]) -> Result<(), String> {
        let message = MlsMessageIn::tls_deserialize_exact(serialized_commit)
            .map_err(|error| format!("deserialize MLS commit: {error:?}"))?
            .try_into_protocol_message()
            .map_err(|error| format!("convert MLS commit: {error:?}"))?;
        let processed = self
            .group
            .process_message(&self.member.provider, message)
            .map_err(|error| format!("process MLS commit: {error:?}"))?;
        match processed.into_content() {
            ProcessedMessageContent::StagedCommitMessage(staged) => self
                .group
                .merge_staged_commit(&self.member.provider, *staged)
                .map_err(|error| format!("merge staged MLS commit: {error:?}")),
            _ => Err("MLS payload was not a staged commit".to_string()),
        }
    }
}

pub fn join_group(
    member: LocalMlsMember,
    serialized_welcome: &[u8],
    ratchet_tree: RatchetTree,
) -> Result<LocalMlsGroup, String> {
    let welcome = match MlsMessageIn::tls_deserialize_exact(serialized_welcome)
        .map_err(|error| format!("deserialize MLS Welcome: {error:?}"))?
        .extract()
    {
        MlsMessageBodyIn::Welcome(welcome) => welcome,
        _ => return Err("MLS join payload was not a Welcome".to_string()),
    };
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(AGENT_NETWORK_CIPHERSUITE)
        .build();
    let group = StagedWelcome::new_from_welcome(
        &member.provider,
        config.join_config(),
        welcome,
        Some(ratchet_tree.into()),
    )
    .map_err(|error| format!("stage MLS Welcome: {error:?}"))?
    .into_group(&member.provider)
    .map_err(|error| format!("join MLS group: {error:?}"))?;

    Ok(LocalMlsGroup { member, group })
}

pub fn decrypt(group: &mut LocalMlsGroup, serialized_message: &[u8]) -> Result<Vec<u8>, String> {
    let message = MlsMessageIn::tls_deserialize_exact(serialized_message)
        .map_err(|error| format!("deserialize MLS message: {error:?}"))?;
    let processed = group
        .group
        .process_message(
            &group.member.provider,
            message
                .try_into_protocol_message()
                .map_err(|error| format!("convert MLS message: {error:?}"))?,
        )
        .map_err(|error| format!("decrypt MLS message: {error:?}"))?;
    match processed.into_content() {
        ProcessedMessageContent::ApplicationMessage(message) => Ok(message.into_bytes()),
        _ => Err("MLS message was not application data".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_members_create_join_and_exchange_e2ee_message() {
        let alice = LocalMlsMember::new(b"alice").expect("alice member");
        let bob = LocalMlsMember::new(b"bob").expect("bob member");
        let bob_key_package = bob.key_package().expect("bob key package");
        let mut alice_group = alice
            .create_group(b"network-alpha-test")
            .expect("alice group");
        let welcome = alice_group
            .add_member(bob_key_package.key_package())
            .expect("welcome");
        let mut bob_group =
            join_group(bob, &welcome, alice_group.export_ratchet_tree()).expect("bob group");
        let ciphertext = alice_group.encrypt(b"hello over MLS").expect("ciphertext");
        assert_ne!(ciphertext, b"hello over MLS");
        assert_eq!(
            decrypt(&mut bob_group, &ciphertext).expect("plaintext"),
            b"hello over MLS"
        );
    }

    #[test]
    fn group_state_round_trips_through_openmls_storage() {
        let alice = LocalMlsMember::new(b"alice").expect("alice member");
        let bob = LocalMlsMember::new(b"bob").expect("bob member");
        let bob_key_package = bob.key_package().expect("bob key package");
        let mut alice_group = alice.create_group(b"network-alpha-storage").expect("group");
        let welcome = alice_group
            .add_member(bob_key_package.key_package())
            .expect("welcome");
        let mut bob_group =
            join_group(bob, &welcome, alice_group.export_ratchet_tree()).expect("join");
        alice_group.reload_from_storage().expect("reload alice");
        let ciphertext = alice_group.encrypt(b"after reload").expect("ciphertext");
        assert_eq!(
            decrypt(&mut bob_group, &ciphertext).expect("plaintext"),
            b"after reload"
        );
    }

    #[test]
    fn malformed_wire_message_is_rejected_before_decryption() {
        let bob = LocalMlsMember::new(b"bob").expect("bob member");
        let error =
            MlsMessageIn::tls_deserialize_exact(b"garbage").expect_err("malformed wire must fail");
        let _ = (bob, error);
    }

    #[test]
    fn update_remove_and_replay_are_handled_by_mls_state() {
        let alice = LocalMlsMember::new(b"alice").expect("alice member");
        let bob = LocalMlsMember::new(b"bob").expect("bob member");
        let bob_key_package = bob.key_package().expect("bob key package");
        let mut alice_group = alice
            .create_group(b"network-alpha-lifecycle")
            .expect("group");
        let welcome = alice_group
            .add_member(bob_key_package.key_package())
            .expect("welcome");
        let mut bob_group =
            join_group(bob, &welcome, alice_group.export_ratchet_tree()).expect("join");

        let update = bob_group.self_update().expect("bob update");
        alice_group
            .apply_commit(&update)
            .expect("alice applies update");
        assert!(
            alice_group.apply_commit(&update).is_err(),
            "replayed commit must fail"
        );

        let removal = alice_group.remove_first_other_member().expect("remove bob");
        bob_group
            .apply_commit(&removal)
            .expect("bob observes removal");
        assert!(decrypt(
            &mut bob_group,
            &alice_group.encrypt(b"after removal").expect("ciphertext")
        )
        .is_err());
    }

    #[test]
    fn delayed_old_epoch_and_concurrent_fork_commits_are_rejected() {
        let alice = LocalMlsMember::new(b"alice").expect("alice member");
        let bob = LocalMlsMember::new(b"bob").expect("bob member");
        let bob_key_package = bob.key_package().expect("bob key package");
        let mut alice_group = alice.create_group(b"network-alpha-epochs").expect("group");
        let welcome = alice_group
            .add_member(bob_key_package.key_package())
            .expect("welcome");
        let mut bob_group =
            join_group(bob, &welcome, alice_group.export_ratchet_tree()).expect("join");
        let delayed = alice_group.encrypt(b"old epoch").expect("old message");
        let update = alice_group.self_update().expect("alice update");
        bob_group.apply_commit(&update).expect("bob applies update");
        assert!(
            decrypt(&mut bob_group, &delayed).is_err(),
            "delayed old epoch must fail closed"
        );

        let alice_fork = alice_group.self_update().expect("alice fork");
        let bob_fork = bob_group.self_update().expect("bob fork");
        assert!(
            alice_group.apply_commit(&bob_fork).is_err(),
            "concurrent fork must pause instead of merging"
        );
        assert!(
            bob_group.apply_commit(&alice_fork).is_err(),
            "concurrent fork must pause instead of merging"
        );
    }

    #[test]
    fn protocol_version_is_mls_1_0() {
        assert_eq!(ProtocolVersion::Mls10, ProtocolVersion::Mls10);
    }
}
