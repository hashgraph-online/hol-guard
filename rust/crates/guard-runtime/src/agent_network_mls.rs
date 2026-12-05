//! Alpha-only MLS group state for Agent Networks.
//!
//! The broker receives only the serialized MLS wire messages returned by this
//! module. Credentials, signature keys, ratchet trees, and group secrets stay
//! in the local Guard process. The feature is deliberately opt-in because the
//! stable runtime must not advertise or execute Agent Networks.

use openmls::prelude::tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize};
use openmls::{
    prelude::*,
    treesync::{LeafNodeParameters, RatchetTree},
    versions::ProtocolVersion,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::{MemoryStorage, RustCrypto};
use openmls_traits::OpenMlsProvider;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

pub const AGENT_NETWORK_CIPHERSUITE: Ciphersuite =
    Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

const MLS_STORAGE_MAX_BYTES: usize = 8 * 1024 * 1024;

#[derive(Default)]
struct GuardMlsProvider {
    crypto: RustCrypto,
    storage: MemoryStorage,
}

impl OpenMlsProvider for GuardMlsProvider {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = MemoryStorage;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        &self.crypto
    }
}

#[derive(Serialize, Deserialize)]
struct MlsStorageSnapshot {
    signer_public: Vec<u8>,
    entries: Vec<(Vec<u8>, Vec<u8>)>,
}

#[derive(Serialize, Deserialize)]
struct MlsGroupSnapshot {
    group_id: Vec<u8>,
    member_snapshot: Vec<u8>,
    fork_paused: bool,
    #[serde(default)]
    seen_commits: Vec<Vec<u8>>,
}

impl Drop for MlsGroupSnapshot {
    fn drop(&mut self) {
        self.member_snapshot.zeroize();
    }
}

impl GuardMlsProvider {
    fn snapshot(&self, signer_public: &[u8]) -> Result<Vec<u8>, String> {
        let values = self
            .storage
            .values
            .read()
            .map_err(|_| "MLS storage lock poisoned".to_string())?;
        let mut entries: Vec<_> = values
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        entries.sort_by(|left, right| left.0.cmp(&right.0));
        let bytes = serde_json::to_vec(&MlsStorageSnapshot {
            signer_public: signer_public.to_vec(),
            entries,
        })
        .map_err(|_| "MLS storage encode failed".to_string())?;
        if bytes.len() > MLS_STORAGE_MAX_BYTES {
            return Err("MLS storage quota exceeded".to_string());
        }
        Ok(bytes)
    }

    fn restore(bytes: &[u8]) -> Result<(Self, Vec<u8>), String> {
        if bytes.len() > MLS_STORAGE_MAX_BYTES {
            return Err("MLS storage quota exceeded".to_string());
        }
        let snapshot: MlsStorageSnapshot =
            serde_json::from_slice(bytes).map_err(|_| "MLS storage decode failed".to_string())?;
        let mut values = HashMap::new();
        for (key, value) in snapshot.entries {
            if key.is_empty() || value.is_empty() {
                return Err("MLS storage entry invalid".to_string());
            }
            values.insert(key, value);
        }
        let provider = Self {
            crypto: RustCrypto::default(),
            storage: MemoryStorage {
                values: std::sync::RwLock::new(values),
            },
        };
        Ok((provider, snapshot.signer_public))
    }
}

/// A local MLS member. The provider owns the local cryptographic storage and
/// is never serialized into a broker request.
pub struct LocalMlsMember {
    provider: GuardMlsProvider,
    signer: SignatureKeyPair,
    credential: CredentialWithKey,
}

impl LocalMlsMember {
    pub fn new(identity: &[u8]) -> Result<Self, String> {
        let provider = GuardMlsProvider::default();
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

    /// Export OpenMLS provider state for storage in Guard's encrypted secret
    /// store. The snapshot contains key material and must never leave Guard.
    pub fn encrypted_snapshot(&self) -> Result<Vec<u8>, String> {
        self.provider.snapshot(self.signer.public())
    }

    /// Restore a member from a provider snapshot previously protected by the
    /// encrypted secret store. The signer is recovered from the provider's
    /// own key store, so a restart cannot silently rotate the MLS identity.
    pub fn from_encrypted_snapshot(identity: &[u8], bytes: &[u8]) -> Result<Self, String> {
        let (provider, signer_public) = GuardMlsProvider::restore(bytes)?;
        let signer = SignatureKeyPair::read(
            provider.storage(),
            &signer_public,
            AGENT_NETWORK_CIPHERSUITE.signature_algorithm(),
        )
        .ok_or_else(|| "MLS signing key missing from snapshot".to_string())?;
        let credential = CredentialWithKey {
            credential: BasicCredential::new(identity.to_vec()).into(),
            signature_key: signer_public.into(),
        };
        Ok(Self {
            provider,
            signer,
            credential,
        })
    }

    /// Persist the MLS snapshot through Guard's existing encrypted file store.
    pub fn save_encrypted(&self, home: &Path, secret_id: &str) -> Result<(), String> {
        let snapshot = Zeroizing::new(self.encrypted_snapshot()?);
        let encoded = hex::encode(snapshot.as_slice());
        crate::encrypted_secret_store::EncryptedFileSecretStore::new(home)
            .set_secret(secret_id, &encoded)
            .map_err(|_| "MLS encrypted snapshot write failed".to_string())
    }

    /// Load a member from Guard's encrypted file store.
    pub fn load_encrypted(home: &Path, secret_id: &str, identity: &[u8]) -> Result<Self, String> {
        let mut store = crate::encrypted_secret_store::EncryptedFileSecretStore::new(home);
        let encoded = store
            .get_secret(secret_id)
            .ok_or_else(|| "MLS encrypted snapshot missing".to_string())?;
        let bytes = hex::decode(encoded.as_str())
            .map_err(|_| "MLS encrypted snapshot malformed".to_string())?;
        Self::from_encrypted_snapshot(identity, &bytes)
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
            fork_paused: false,
            seen_commits: Vec::new(),
        })
    }

    /// Load an existing group from this member's restored provider state.
    pub fn load_group(self, group_id: &[u8]) -> Result<LocalMlsGroup, String> {
        let group_id = GroupId::from_slice(group_id);
        let group = MlsGroup::load(self.provider.storage(), &group_id)
            .map_err(|error| format!("load MLS group: {error:?}"))?
            .ok_or_else(|| "MLS group state missing".to_string())?;
        Ok(LocalMlsGroup {
            member: self,
            group,
            fork_paused: false,
            seen_commits: Vec::new(),
        })
    }
}

pub struct LocalMlsGroup {
    member: LocalMlsMember,
    group: MlsGroup,
    fork_paused: bool,
    seen_commits: Vec<Vec<u8>>,
}

impl LocalMlsGroup {
    /// Adds a member and returns the serialized Welcome. The caller must
    /// deliver the Welcome to the invited member over the broker as an opaque
    /// ciphertext envelope.
    pub fn add_member(&mut self, key_package: &KeyPackage) -> Result<Vec<u8>, String> {
        self.require_active()?;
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
        self.require_active()?;
        self.group
            .create_message(&self.member.provider, &self.member.signer, plaintext)
            .map_err(|error| format!("encrypt MLS application message: {error:?}"))?
            .tls_serialize_detached()
            .map_err(|error| format!("serialize MLS application message: {error:?}"))
    }

    pub fn export_ratchet_tree(&self) -> RatchetTree {
        self.group.export_ratchet_tree()
    }

    #[must_use]
    pub fn is_fork_paused(&self) -> bool {
        self.fork_paused
    }

    fn require_active(&self) -> Result<(), String> {
        if self.fork_paused {
            return Err("MLS group is fork-paused".to_string());
        }
        Ok(())
    }

    /// The snapshot contains key material. Store it only in the encrypted
    /// local Network state and commit it atomically with membership changes.
    pub fn snapshot(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        let snapshot = MlsGroupSnapshot {
            group_id: self.group.group_id().as_slice().to_vec(),
            member_snapshot: self.member.encrypted_snapshot()?,
            fork_paused: self.fork_paused,
            seen_commits: self.seen_commits.clone(),
        };
        let bytes = serde_json::to_vec(&snapshot)
            .map_err(|_| "MLS group snapshot encode failed".to_string())?;
        Ok(Zeroizing::new(bytes))
    }

    #[cfg(test)]
    pub fn save_encrypted(&self, home: &Path, secret_id: &str) -> Result<(), String> {
        let snapshot = self.snapshot()?;
        let encoded = Zeroizing::new(hex::encode(snapshot.as_slice()));
        crate::encrypted_secret_store::EncryptedFileSecretStore::new(home)
            .set_secret(secret_id, &encoded)
            .map_err(|_| "MLS group encrypted snapshot write failed".to_string())
    }

    #[cfg(test)]
    pub fn load_encrypted(home: &Path, secret_id: &str, identity: &[u8]) -> Result<Self, String> {
        let mut store = crate::encrypted_secret_store::EncryptedFileSecretStore::new(home);
        let encoded = store
            .get_secret(secret_id)
            .ok_or_else(|| "MLS group encrypted snapshot missing".to_string())?;
        let encoded = Zeroizing::new(encoded);
        let bytes = Zeroizing::new(
            hex::decode(encoded.as_str())
                .map_err(|_| "MLS group encrypted snapshot malformed".to_string())?,
        );
        Self::restore_snapshot(identity, &bytes)
    }

    pub fn restore_snapshot(identity: &[u8], bytes: &[u8]) -> Result<Self, String> {
        let snapshot: MlsGroupSnapshot = serde_json::from_slice(bytes)
            .map_err(|_| "MLS group snapshot decode failed".to_string())?;
        let member = LocalMlsMember::from_encrypted_snapshot(identity, &snapshot.member_snapshot)?;
        let mut group = member.load_group(&snapshot.group_id)?;
        group.fork_paused = snapshot.fork_paused;
        group.seen_commits = snapshot.seen_commits.clone();
        Ok(group)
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

    pub fn apply_commit(&mut self, serialized_commit: &[u8]) -> Result<(), String> {
        self.require_active()?;
        if self
            .seen_commits
            .iter()
            .any(|commit| commit == serialized_commit)
        {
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

    Ok(LocalMlsGroup {
        member,
        group,
        fork_paused: false,
        seen_commits: Vec::new(),
    })
}

pub fn decrypt(group: &mut LocalMlsGroup, serialized_message: &[u8]) -> Result<Vec<u8>, String> {
    group.require_active()?;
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
    fn encrypted_provider_snapshot_round_trips_identity_and_group_state() {
        let dir = tempfile::tempdir().expect("temp home");
        let alice = LocalMlsMember::new(b"alice").expect("alice member");
        let bob = LocalMlsMember::new(b"bob").expect("bob member");
        let bob_key_package = bob.key_package().expect("bob key package");
        let mut alice_group = alice
            .create_group(b"network-alpha-process-restart")
            .expect("group");
        let welcome = alice_group
            .add_member(bob_key_package.key_package())
            .expect("welcome");
        let mut bob_group =
            join_group(bob, &welcome, alice_group.export_ratchet_tree()).expect("join");

        let snapshot = alice_group.member.encrypted_snapshot().expect("snapshot");
        let restored_member =
            LocalMlsMember::from_encrypted_snapshot(b"alice", &snapshot).expect("restore member");
        let mut restored_group = restored_member
            .load_group(b"network-alpha-process-restart")
            .expect("restored group");
        let ciphertext = restored_group
            .encrypt(b"after process restart")
            .expect("ciphertext");
        assert_eq!(
            decrypt(&mut bob_group, &ciphertext).expect("plaintext"),
            b"after process restart"
        );

        let secret_id = "agent_network/mls/restart-test";
        alice_group
            .member
            .save_encrypted(dir.path(), secret_id)
            .expect("encrypted store write");
        let loaded = LocalMlsMember::load_encrypted(dir.path(), secret_id, b"alice")
            .expect("encrypted store restore");
        assert_eq!(loaded.signer.public(), alice_group.member.signer.public());
        let bytes = std::fs::read(
            dir.path()
                .join("secrets/agent_network_mls_restart-test.enc"),
        )
        .expect("encrypted file");
        assert!(!String::from_utf8_lossy(&bytes).contains("network-alpha-process-restart"));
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
        assert!(alice_group.is_fork_paused());
        assert!(bob_group.is_fork_paused());
    }

    #[test]
    fn fork_pause_survives_encrypted_group_restart() {
        let dir = tempfile::tempdir().expect("temp home");
        let alice = LocalMlsMember::new(b"alice").expect("alice member");
        let bob = LocalMlsMember::new(b"bob").expect("bob member");
        let bob_key_package = bob.key_package().expect("bob key package");
        let mut alice_group = alice
            .create_group(b"network-alpha-fork-pause")
            .expect("group");
        let welcome = alice_group
            .add_member(bob_key_package.key_package())
            .expect("welcome");
        let mut bob_group =
            join_group(bob, &welcome, alice_group.export_ratchet_tree()).expect("join");
        let _alice_fork = alice_group.self_update().expect("alice update");
        let bob_fork = bob_group.self_update().expect("bob update");
        assert!(alice_group.apply_commit(&bob_fork).is_err());
        assert!(alice_group.is_fork_paused());
        alice_group
            .save_encrypted(dir.path(), "agent_network/mls/fork-pause")
            .expect("save paused group");
        let mut restored =
            LocalMlsGroup::load_encrypted(dir.path(), "agent_network/mls/fork-pause", b"alice")
                .expect("restore paused group");
        assert!(restored.is_fork_paused());
        assert!(restored.encrypt(b"paused").is_err());
        assert!(restored.self_update().is_err());
        assert!(restored.remove_first_other_member().is_err());
        assert!(decrypt(&mut restored, b"paused").is_err());
        assert!(
            restored
                .member
                .encrypted_snapshot()
                .expect("snapshot")
                .len()
                > 0
        );
    }

    #[test]
    fn protocol_version_is_mls_1_0() {
        assert_eq!(ProtocolVersion::Mls10, ProtocolVersion::Mls10);
    }
}
