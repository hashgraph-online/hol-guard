use super::super::tests::{binding, fixture, push, write_current_ack, Fixture};
use super::*;
use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

const DAEMON: &str = "11111111111111111111111111111111";
const ONE_SHOT: &str = "22222222222222222222222222222222";
const SECOND_SHOT: &str = "33333333333333333333333333333333";

fn managed_fixture(label: &str) -> Fixture {
    let mut fixture = fixture(label);
    fixture.store =
        PolicySnapshotStore::new_with_resident_generation(&fixture.root, &"a".repeat(64), 7)
            .unwrap();
    fixture
}

fn workspace(fixture: &Fixture) -> &str {
    fixture.root.to_str().unwrap()
}

/// Push a binding for `publication` while holding its readiness lease.
fn bind(fixture: &Fixture, publication: &str) -> File {
    let directory = fixture.root.join(DIRECT_LANE_ACK_DIRECTORY);
    fs::create_dir_all(&directory).unwrap();
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
    let lease = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(directory.join(format!(".workspace-readiness-{publication}.live")))
        .unwrap();
    fs2::FileExt::lock_exclusive(&lease).unwrap();
    push_lane(fixture, publication, &lease);
    lease
}

/// Push `publication`'s binding again under the lease it already holds.
fn push_lane(fixture: &Fixture, publication: &str, lease: &File) {
    let identity = lease.metadata().unwrap();
    let mut lane = binding(fixture, workspace(fixture));
    lane["evidence_drain"] = json!(true);
    lane["evidence_consumer"] = json!(publication);
    lane["structured_output_config"] = json!({"publication": publication});
    lane["workspace_readiness_lease"] = json!({
        "publication": publication, "device": identity.dev(), "inode": identity.ino(),
    });
    push(fixture, Some(lane)).unwrap();
}

fn write_ack(fixture: &Fixture, publication: &str) {
    write_current_ack(fixture);
    let path = fixture
        .root
        .join(DIRECT_LANE_ACK_DIRECTORY)
        .join(DIRECT_LANE_ACK_FILE_NAME);
    let mut ack: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    ack["evidence_consumer"] = json!(publication);
    fs::write(path, serde_json::to_vec(&ack).unwrap()).unwrap();
}

/// The consumer of the binding a settled hook is admitted under.
fn admitted_consumer(fixture: &Fixture) -> Result<Option<String>, DirectLaneDefer> {
    fixture
        .store
        .admit_direct_hook_or_subdirectory_by(workspace(fixture), Instant::now())
        .map(|(_, binding)| binding.evidence_consumer.clone())
}

fn structured_view(fixture: &Fixture) -> Option<Option<Value>> {
    fixture.store.structured_output_binding(
        fixture.snapshot.generation,
        &fixture.snapshot.policy_digest,
        Some(Instant::now()),
    )
}

#[test]
fn a_one_shot_publisher_cannot_unbind_the_lane_the_ack_attests() {
    let fixture = managed_fixture("attested-one-shot");
    let _daemon = bind(&fixture, DAEMON);
    write_ack(&fixture, DAEMON);
    assert_eq!(admitted_consumer(&fixture), Ok(Some(DAEMON.into())));

    // A CLI hook worker pushes the same policy with its own consumer while
    // the daemon keeps the ACK and its readiness lease.
    let one_shot = bind(&fixture, ONE_SHOT);
    assert_eq!(admitted_consumer(&fixture), Ok(Some(DAEMON.into())));
    assert_eq!(
        structured_view(&fixture),
        Some(Some(json!({"publication": DAEMON})))
    );
    assert!(fixture
        .store
        .evidence_consumer_binding(DAEMON, false)
        .is_some());
    assert!(fixture
        .store
        .evidence_consumer_binding(ONE_SHOT, false)
        .is_none());

    // Once the one-shot publisher exits, nothing can attest its binding again.
    drop(one_shot);
    assert_eq!(admitted_consumer(&fixture), Ok(Some(DAEMON.into())));
    assert!(fixture.store.direct_lane_replaced.lock().unwrap().is_none());
}

#[test]
fn the_owner_still_moves_its_lane_to_a_new_consumer() {
    let fixture = managed_fixture("attested-owner-rebind");
    let first = bind(&fixture, DAEMON);
    write_ack(&fixture, DAEMON);
    let _second = bind(&fixture, ONE_SHOT);
    // Until the owner writes the new ACK, the old one still attests the old
    // consumer, whose lease is still held.
    assert_eq!(admitted_consumer(&fixture), Ok(Some(DAEMON.into())));

    drop(first);
    write_ack(&fixture, ONE_SHOT);
    assert_eq!(admitted_consumer(&fixture), Ok(Some(ONE_SHOT.into())));
    assert_eq!(
        structured_view(&fixture),
        Some(Some(json!({"publication": ONE_SHOT})))
    );
    assert!(fixture
        .store
        .evidence_consumer_binding(ONE_SHOT, false)
        .is_some());
}

#[test]
fn a_released_consumer_is_never_restored() {
    let fixture = managed_fixture("attested-released");
    let first = bind(&fixture, DAEMON);
    write_ack(&fixture, DAEMON);
    drop(first);
    let _second = bind(&fixture, ONE_SHOT);
    assert_eq!(
        admitted_consumer(&fixture),
        Err(DirectLaneDefer::AckMismatch)
    );
    assert_eq!(structured_view(&fixture), None);
}

#[test]
fn repeated_one_shot_pushes_keep_the_attested_binding() {
    let fixture = managed_fixture("attested-repeated");
    let _daemon = bind(&fixture, DAEMON);
    write_ack(&fixture, DAEMON);
    let _one_shot = bind(&fixture, ONE_SHOT);
    let _second_shot = bind(&fixture, SECOND_SHOT);
    assert_eq!(admitted_consumer(&fixture), Ok(Some(DAEMON.into())));
    assert_eq!(
        structured_view(&fixture),
        Some(Some(json!({"publication": DAEMON})))
    );
}

#[test]
fn a_one_shot_publisher_that_writes_its_own_ack_twice_returns_the_lane_to_the_daemon() {
    let fixture = managed_fixture("attested-one-shot-ack-twice");
    let _daemon = bind(&fixture, DAEMON);
    write_ack(&fixture, DAEMON);
    let ack = fixture
        .root
        .join(DIRECT_LANE_ACK_DIRECTORY)
        .join(DIRECT_LANE_ACK_FILE_NAME);
    // A contained run's CLI publishes, writes its own ACK, then withdraws:
    // it removes that ACK and releases its lease.
    let one_shot = bind(&fixture, ONE_SHOT);
    write_ack(&fixture, ONE_SHOT);
    assert_eq!(admitted_consumer(&fixture), Ok(Some(ONE_SHOT.into())));
    fs::remove_file(&ack).unwrap();
    drop(one_shot);
    // It publishes again before the daemon renews its ACK. No ACK names
    // anyone, but only the daemon still holds its lease.
    let second_shot = bind(&fixture, SECOND_SHOT);
    write_ack(&fixture, SECOND_SHOT);
    fs::remove_file(&ack).unwrap();
    drop(second_shot);
    // The daemon's renewal names its own consumer again.
    write_ack(&fixture, DAEMON);
    assert_eq!(admitted_consumer(&fixture), Ok(Some(DAEMON.into())));
    assert_eq!(
        structured_view(&fixture),
        Some(Some(json!({"publication": DAEMON})))
    );
}

#[test]
fn a_one_shot_that_takes_the_ack_after_a_restore_returns_the_lane_to_the_daemon() {
    let fixture = managed_fixture("attested-settle-keeps-daemon");
    let _daemon = bind(&fixture, DAEMON);
    write_ack(&fixture, DAEMON);
    let ack = fixture
        .root
        .join(DIRECT_LANE_ACK_DIRECTORY)
        .join(DIRECT_LANE_ACK_FILE_NAME);
    // A contained run's CLI publishes; a read restores the daemon's binding.
    let one_shot = bind(&fixture, ONE_SHOT);
    assert_eq!(admitted_consumer(&fixture), Ok(Some(DAEMON.into())));
    // The CLI then writes its own ACK, so the lane settles on it.
    write_ack(&fixture, ONE_SHOT);
    assert_eq!(admitted_consumer(&fixture), Ok(Some(ONE_SHOT.into())));
    // It withdraws: it removes that ACK and releases its lease.
    fs::remove_file(&ack).unwrap();
    drop(one_shot);
    // A second contained run publishes and withdraws the same way.
    let second_shot = bind(&fixture, SECOND_SHOT);
    write_ack(&fixture, SECOND_SHOT);
    fs::remove_file(&ack).unwrap();
    drop(second_shot);
    // The daemon still holds its lease, and its renewal names it again.
    write_ack(&fixture, DAEMON);
    assert_eq!(admitted_consumer(&fixture), Ok(Some(DAEMON.into())));
    assert_eq!(
        structured_view(&fixture),
        Some(Some(json!({"publication": DAEMON})))
    );
}

#[test]
fn a_one_shot_refresh_keeps_the_attested_binding() {
    let fixture = managed_fixture("attested-refresh");
    let _daemon = bind(&fixture, DAEMON);
    write_ack(&fixture, DAEMON);
    let one_shot = bind(&fixture, ONE_SHOT);
    push_lane(&fixture, ONE_SHOT, &one_shot);
    assert_eq!(admitted_consumer(&fixture), Ok(Some(DAEMON.into())));
    assert_eq!(
        structured_view(&fixture),
        Some(Some(json!({"publication": DAEMON})))
    );
}

#[test]
fn a_restored_binding_leaves_once_its_lease_is_released() {
    let fixture = managed_fixture("attested-restored-release");
    let daemon = bind(&fixture, DAEMON);
    write_ack(&fixture, DAEMON);
    let _one_shot = bind(&fixture, ONE_SHOT);
    assert_eq!(admitted_consumer(&fixture), Ok(Some(DAEMON.into())));
    drop(daemon);
    assert_eq!(
        admitted_consumer(&fixture),
        Err(DirectLaneDefer::AckMismatch)
    );
    assert_eq!(structured_view(&fixture), None);
}

#[test]
fn a_withdrawn_restored_consumer_can_still_drain() {
    let fixture = managed_fixture("attested-withdrawn-drain");
    let daemon = bind(&fixture, DAEMON);
    write_ack(&fixture, DAEMON);
    let _one_shot = bind(&fixture, ONE_SHOT);
    assert_eq!(admitted_consumer(&fixture), Ok(Some(DAEMON.into())));

    // The daemon withdraws: it releases its lease and removes its ACK.
    drop(daemon);
    fs::remove_file(
        fixture
            .root
            .join(DIRECT_LANE_ACK_DIRECTORY)
            .join(DIRECT_LANE_ACK_FILE_NAME),
    )
    .unwrap();
    assert!(admitted_consumer(&fixture).is_err());
    assert!(fixture
        .store
        .evidence_consumer_binding(DAEMON, false)
        .is_none());
    assert!(fixture
        .store
        .evidence_consumer_binding(DAEMON, true)
        .is_some());
}

#[test]
fn a_withdrawn_consumer_drains_after_the_bound_publisher_refreshes() {
    let fixture = managed_fixture("attested-withdrawn-refresh");
    let daemon = bind(&fixture, DAEMON);
    write_ack(&fixture, DAEMON);
    let one_shot = bind(&fixture, ONE_SHOT);
    assert_eq!(admitted_consumer(&fixture), Ok(Some(DAEMON.into())));
    drop(daemon);
    fs::remove_file(
        fixture
            .root
            .join(DIRECT_LANE_ACK_DIRECTORY)
            .join(DIRECT_LANE_ACK_FILE_NAME),
    )
    .unwrap();
    assert!(admitted_consumer(&fixture).is_err());

    // The bound one-shot publisher refreshes the same policy and consumer.
    push_lane(&fixture, ONE_SHOT, &one_shot);
    assert!(admitted_consumer(&fixture).is_err());
    assert!(fixture
        .store
        .evidence_consumer_binding(DAEMON, true)
        .is_some());
}

#[test]
fn a_displaced_consumer_released_before_any_restore_can_still_drain() {
    let fixture = managed_fixture("attested-displaced-withdrawn");
    let daemon = bind(&fixture, DAEMON);
    write_ack(&fixture, DAEMON);
    let _one_shot = bind(&fixture, ONE_SHOT);

    // No read restored the daemon before it withdrew.
    drop(daemon);
    fs::remove_file(
        fixture
            .root
            .join(DIRECT_LANE_ACK_DIRECTORY)
            .join(DIRECT_LANE_ACK_FILE_NAME),
    )
    .unwrap();
    assert!(admitted_consumer(&fixture).is_err());
    assert!(fixture
        .store
        .evidence_consumer_binding(DAEMON, false)
        .is_none());
    assert!(fixture
        .store
        .evidence_consumer_binding(DAEMON, true)
        .is_some());
}

#[cfg(unix)]
#[test]
fn every_displaced_consumer_keeps_its_shutdown_drain_after_later_pushes() {
    let fixture = managed_fixture("attested-displaced-chain");
    let first = bind(&fixture, DAEMON);
    write_ack(&fixture, DAEMON);
    let second = bind(&fixture, ONE_SHOT);
    // A third push replaces the record of the first displaced publisher.
    let _third = bind(&fixture, SECOND_SHOT);
    drop(first);
    drop(second);
    fs::remove_file(
        fixture
            .root
            .join(DIRECT_LANE_ACK_DIRECTORY)
            .join(DIRECT_LANE_ACK_FILE_NAME),
    )
    .unwrap();
    let _ = admitted_consumer(&fixture);
    for publication in [DAEMON, ONE_SHOT] {
        assert!(
            fixture
                .store
                .evidence_consumer_binding(publication, true)
                .is_some(),
            "{publication} lost its shutdown drain"
        );
    }
    assert!(fixture
        .store
        .evidence_consumer_binding("never-bound", true)
        .is_none());
}

#[test]
fn the_ack_owner_retakes_the_lane_after_a_one_shot_leaves_it_bound() {
    let fixture = managed_fixture("attested-owner-retake");
    let daemon = bind(&fixture, DAEMON);
    write_ack(&fixture, DAEMON);
    let one_shot = bind(&fixture, ONE_SHOT);
    assert_eq!(admitted_consumer(&fixture), Ok(Some(DAEMON.into())));

    // One read finds the daemon's lease unheld, so the restored binding
    // leaves and the one-shot binding is bound again.
    fs2::FileExt::unlock(&daemon).unwrap();
    assert_eq!(
        admitted_consumer(&fixture),
        Err(DirectLaneDefer::AckMismatch)
    );
    fs2::FileExt::lock_exclusive(&daemon).unwrap();

    // The one-shot publisher exits. The ACK still names the daemon, whose
    // lease is held, so the daemon's binding serves the lane again.
    drop(one_shot);
    assert_eq!(admitted_consumer(&fixture), Ok(Some(DAEMON.into())));
    assert_eq!(
        structured_view(&fixture),
        Some(Some(json!({"publication": DAEMON})))
    );
    assert!(fixture
        .store
        .evidence_consumer_binding(DAEMON, false)
        .is_some());
}

#[test]
fn a_released_owner_is_not_retaken() {
    let fixture = managed_fixture("attested-owner-released");
    let daemon = bind(&fixture, DAEMON);
    write_ack(&fixture, DAEMON);
    let one_shot = bind(&fixture, ONE_SHOT);
    assert_eq!(admitted_consumer(&fixture), Ok(Some(DAEMON.into())));
    drop(daemon);
    assert!(admitted_consumer(&fixture).is_err());
    drop(one_shot);
    assert_eq!(
        admitted_consumer(&fixture),
        Err(DirectLaneDefer::AckMismatch)
    );
    assert_eq!(structured_view(&fixture), None);
}
