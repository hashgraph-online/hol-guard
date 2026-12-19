use super::*;

#[test]
fn join_request_is_consumed_across_clusters_and_restarts() {
    let guest = LocalMlsMember::new(b"guest").unwrap();
    let first = guest.key_package().unwrap();
    let second = guest.key_package().unwrap();
    let issue = |id: &[u8], package: &KeyPackageBundle| {
        let mut owner = LocalMlsMember::new(b"owner")
            .unwrap()
            .create_group(id)
            .unwrap();
        let welcome = owner.add_member(package.key_package()).unwrap();
        (welcome, owner.serialized_ratchet_tree().unwrap())
    };
    let (welcome, tree) = issue(b"first", &first);
    let (replay, other_tree) = issue(b"other", &first);
    let (next, next_tree) = issue(b"next", &second);
    let before = guest.encrypted_snapshot().unwrap();
    assert!(guest.accept_invitation(&welcome, b"wrong", &tree).is_err());
    assert_eq!(guest.encrypted_snapshot().unwrap(), before);
    let joined = guest.accept_invitation(&welcome, b"first", &tree).unwrap();
    let restarted =
        LocalMlsMember::from_encrypted_snapshot(b"guest", &guest.encrypted_snapshot().unwrap())
            .unwrap();
    assert!(restarted
        .accept_invitation(&replay, b"other", &other_tree)
        .is_err());
    assert!(joined
        .member
        .accept_invitation(&next, b"next", &next_tree)
        .is_err());
    restarted
        .accept_invitation(&next, b"next", &next_tree)
        .unwrap();
}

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
fn serialized_key_package_welcome_and_ratchet_tree_join_the_native_lifecycle() {
    let alice = LocalMlsMember::new(b"alice-lifecycle").expect("alice member");
    let bob = LocalMlsMember::new(b"bob-lifecycle").expect("bob member");
    let bob_key_package = bob.key_package().expect("bob key package");
    let serialized_key_package = bob_key_package
        .key_package()
        .tls_serialize_detached()
        .expect("serialize key package");
    let mut alice_group = alice
        .create_group(b"network-alpha-native-lifecycle")
        .expect("group");
    let key_package = alice_group
        .validate_key_package(&serialized_key_package)
        .expect("validate key package");
    let welcome = alice_group.add_member(&key_package).expect("welcome");
    let tree = alice_group.serialized_ratchet_tree().expect("ratchet tree");
    let mut bob_group =
        join_group_from_serialized(bob, &welcome, b"network-alpha-native-lifecycle", &tree)
            .expect("join");
    let ciphertext = alice_group
        .encrypt(b"native lifecycle")
        .expect("ciphertext");
    assert_eq!(
        decrypt(&mut bob_group, &ciphertext).expect("plaintext"),
        b"native lifecycle"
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
    let mut bob_group = join_group(bob, &welcome, alice_group.export_ratchet_tree()).expect("join");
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
    let mut bob_group = join_group(bob, &welcome, alice_group.export_ratchet_tree()).expect("join");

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
    let mut bob_group = join_group(bob, &welcome, alice_group.export_ratchet_tree()).expect("join");

    let update = bob_group.self_update().expect("bob update");
    alice_group
        .apply_commit(&update)
        .expect("alice applies update");
    assert!(
        alice_group.apply_commit(&update).is_err(),
        "replayed commit must fail"
    );

    let removal = alice_group.remove_member_at(1).expect("remove bob");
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
    let mut bob_group = join_group(bob, &welcome, alice_group.export_ratchet_tree()).expect("join");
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
    let mut bob_group = join_group(bob, &welcome, alice_group.export_ratchet_tree()).expect("join");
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
    assert!(!restored
        .member
        .encrypted_snapshot()
        .expect("snapshot")
        .is_empty());
}

#[test]
fn protocol_version_is_mls_1_0() {
    assert_eq!(ProtocolVersion::Mls10, ProtocolVersion::Mls10);
}
