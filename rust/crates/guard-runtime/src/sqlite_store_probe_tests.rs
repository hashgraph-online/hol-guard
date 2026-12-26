use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rusqlite::config::DbConfig;
use rusqlite::{ffi, Connection};
use serde_json::{json, Value};

use super::{
    bounded_probe, classify, detail, observe_store_health, restore, run_command, suffixed,
    usable_identity, Detail, ObservedStoreHealth, State,
};

const WAIT: Duration = Duration::from_secs(1);

fn tempdir() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = crate::test_paths::real(dir.path());
    (dir, root)
}

fn healthy_store(path: &Path) {
    let connection = Connection::open(path).expect("open");
    connection
        .execute_batch("create table keep (value integer); insert into keep values (7);")
        .expect("seed");
}

#[test]
fn drain_health_accepts_a_healthy_wal_without_another_open_connection() {
    let (_dir, root) = tempdir();
    let database = root.join("guard.db");
    let writer = Connection::open(&database).unwrap();
    writer
        .set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
        .unwrap();
    writer
        .execute_batch(
            "pragma journal_mode=WAL; pragma wal_autocheckpoint=0; \
             create table fixture (value integer); insert into fixture values (7);",
        )
        .unwrap();
    drop(writer);
    assert!(suffixed(&database, "-wal").is_file());
    assert!(suffixed(&database, "-shm").is_file());
    assert_eq!(
        observe_store_health(&database, Instant::now() + WAIT),
        ObservedStoreHealth::Healthy
    );
}

#[test]
fn drain_health_accepts_first_read_of_a_closed_wal_store() {
    let (_dir, root) = tempdir();
    let database = root.join("guard.db");
    healthy_store(&database);
    let writer = Connection::open(&database).unwrap();
    writer.execute_batch("pragma journal_mode=WAL;").unwrap();
    drop(writer);
    assert!(!suffixed(&database, "-wal").exists());
    assert!(!suffixed(&database, "-shm").exists());
    assert_eq!(
        observe_store_health(&database, Instant::now() + WAIT),
        ObservedStoreHealth::Healthy
    );
}

#[test]
fn drain_health_distinguishes_in_place_shm_updates_from_replacement() {
    let (_dir, root) = tempdir();
    let database = root.join("guard.db");
    healthy_store(&database);
    let shm = suffixed(&database, "-shm");
    fs::write(&shm, b"fixture").unwrap();
    let initial = usable_identity(&database).unwrap();
    fs::write(&shm, b"updated fixture").unwrap();
    assert!(usable_identity(&database).as_ref() == Some(&initial));
    fs::rename(&shm, root.join("old-shm")).unwrap();
    fs::write(&shm, b"updated fixture").unwrap();
    assert!(usable_identity(&database).as_ref() != Some(&initial));
}

fn text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn answer(request: &Value) -> Value {
    let bytes = run_command(request.to_string().as_bytes()).expect("answer");
    serde_json::from_slice(&bytes).expect("json answer")
}

#[test]
fn quarantine_requires_the_storage_gate_and_stable_corruption() {
    use crate::hook_evidence_store_gate::hold_storage_gate;

    let (_dir, root) = tempdir();
    let store = root.join("guard.db");
    let destination = root.join("guard.db.corrupt-fixture");
    let staged_dir = root.join("sqlite-recovery-fixture");
    fs::create_dir(&staged_dir).unwrap();
    let staged = staged_dir.join("guard.db");
    healthy_store(&staged);
    let request = json!({
        "schema": "sqlite-store-probe.v1",
        "op": "quarantine",
        "path": text(&store),
        "guard_home": text(&root),
        "quarantine_id": "fixture",
        "staged": text(&staged),
        "wait_seconds": 1.0,
    });
    healthy_store(&store);
    let shared = hold_storage_gate(&root, WAIT).unwrap();
    assert_eq!(answer(&request)["status"], "gate_unavailable");
    drop(shared);
    assert_eq!(answer(&request)["status"], "healthy");
    assert!(store.is_file());
    assert!(!destination.exists());

    let writer = Connection::open(&store).unwrap();
    writer.execute_batch("pragma journal_mode=WAL;").unwrap();
    drop(writer);
    assert!(!suffixed(&store, "-wal").exists());
    assert!(!suffixed(&store, "-shm").exists());
    assert_eq!(answer(&request)["status"], "healthy");
    assert!(store.is_file());
    assert!(!destination.exists());

    fs::write(&store, b"not a SQLite database").unwrap();
    let mut expired = request.clone();
    expired["wait_seconds"] = json!(0.000_000_001);
    assert_eq!(answer(&expired)["status"], "unproven");
    assert!(store.is_file());
    assert!(!destination.exists());

    fs::write(&destination, b"previous quarantine").unwrap();
    assert!(run_command(request.to_string().as_bytes()).is_err());
    assert_eq!(fs::read(&destination).unwrap(), b"previous quarantine");
    fs::remove_file(&destination).unwrap();

    fs::File::options()
        .write(true)
        .open(&store)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH - Duration::from_secs(1))
        .unwrap();
    let stamp = super::stamp(&store).unwrap();
    let mut request = request;
    request["expected_stamp"] = json!([stamp[0], stamp[1], stamp[2], 0]);
    assert_eq!(answer(&request)["status"], "changed");
    request["expected_stamp"] = json!([stamp[0], stamp[1], stamp[2], -1_000_000_000i64]);

    assert_eq!(
        answer(&request),
        json!({"status": "reinitialized", "quarantine_id": "fixture", "salvage": {"cloud_review": false,"local_cli": false}}),
    );
    assert_eq!(
        bounded_probe(&store, Instant::now() + WAIT, WAIT),
        State::Healthy
    );
    assert!(!staged.exists());
    assert_eq!(
        Connection::open(&store)
            .unwrap()
            .query_row("pragma journal_mode", [], |row| row.get::<_, String>(0))
            .unwrap(),
        "wal"
    );
    assert_eq!(fs::read(&destination).unwrap(), b"not a SQLite database");
}

#[test]
fn a_fresh_replacement_is_created_and_published_by_the_recovery_command() {
    use crate::hook_evidence_store_gate::hold_storage_gate;

    let (_dir, root) = tempdir();
    let store = root.join("guard.db");
    let corrupt = b"not a SQLite database";
    fs::write(&store, corrupt).unwrap();
    drop(hold_storage_gate(&root, WAIT).unwrap());
    let scratch = tempfile::Builder::new()
        .prefix("sqlite-recovery-")
        .tempdir_in(&root)
        .unwrap();
    let staged = scratch.path().join("guard.db");
    assert!(super::recovery_schema::stage(&root, &store).is_err());
    fs::write(&staged, b"existing scratch").unwrap();
    assert!(super::recovery_schema::stage(&root, &staged).is_err());
    assert_eq!(fs::read(&staged).unwrap(), b"existing scratch");
    fs::remove_file(&staged).unwrap();
    let stamp = super::stamp(&store).unwrap();
    let request = json!({
        "schema": "sqlite-store-probe.v1",
        "op": "quarantine_fresh",
        "path": text(&store),
        "guard_home": text(&root),
        "quarantine_id": "fresh",
        "staged": text(&staged),
        "expected_stamp": &stamp[..4],
        "wait_seconds": 5,
    });
    assert_eq!(answer(&request)["status"], "reinitialized");
    assert_eq!(
        fs::read(root.join("guard.db.corrupt-fresh")).unwrap(),
        corrupt
    );
    let connection = Connection::open(&store).unwrap();
    let installation: String = connection
        .query_row("select installation_id from guard_devices", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(installation.len(), 32);
    assert_eq!(&installation[12..13], "4");
    assert!(matches!(
        installation.as_bytes()[16],
        b'8' | b'9' | b'a' | b'b'
    ));
    assert_eq!(
        connection
            .query_row("pragma auto_vacuum", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        2
    );
    assert!(!staged.exists());
    assert!(scratch.path().is_dir());
}

#[test]
fn the_evidence_writer_recovers_only_a_proven_store_failure() {
    use crate::hook_evidence_store_gate::hold_storage_gate;

    let (_dir, root) = tempdir();
    let store = root.join("guard.db");
    let corrupt = b"not a SQLite database";
    fs::write(&store, corrupt).unwrap();
    let key = super::evidence_store_key(&store).unwrap().unwrap();
    let recover = |code| super::recover_evidence_store(&root, code, &key, Duration::from_secs(5));
    assert!(!recover("native_guard_store_sqlite_corrupt"));
    assert_eq!(fs::read(&store).unwrap(), corrupt);
    drop(hold_storage_gate(&root, WAIT).unwrap());
    assert!(!recover("native_guard_store_busy"));
    assert_eq!(fs::read(&store).unwrap(), corrupt);
    assert!(recover("native_guard_store_sqlite_corrupt"));
    // A lost response can be retried against the old key when the recovery
    // receipt binds it to the installed healthy replacement.
    assert!(recover("native_guard_store_sqlite_io"));
    let healthy_key = super::evidence_store_key(&store).unwrap().unwrap();
    assert!(super::recover_evidence_store(
        &root,
        "native_guard_store_sqlite_io",
        &healthy_key,
        Duration::from_secs(5),
    ));
    assert_eq!(
        bounded_probe(&store, Instant::now() + WAIT, WAIT),
        State::Healthy
    );

    let names: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(!names
        .iter()
        .any(|name| name.starts_with("sqlite-recovery-")));
    let quarantined = names
        .iter()
        .find(|name| name.starts_with("guard.db.corrupt-") && !name.ends_with(".json"))
        .unwrap();
    assert_eq!(fs::read(root.join(quarantined)).unwrap(), corrupt);
    assert!(root.join(format!("{quarantined}.forensics.json")).is_file());
}

#[test]
fn routes_extended_codes_by_their_primary_byte() {
    assert_eq!(classify(ffi::SQLITE_CORRUPT), State::Fatal);
    assert_eq!(classify(ffi::SQLITE_NOTADB), State::Fatal);
    // SQLITE_CORRUPT_VTAB
    assert_eq!(classify(267), State::Fatal);
    // SQLITE_IOERR_READ and SQLITE_IOERR_FSYNC stay I/O whatever they say.
    assert_eq!(classify(266), State::Io);
    assert_eq!(classify(1034), State::Io);
    assert_eq!(classify(ffi::SQLITE_CANTOPEN), State::Unknown);
    assert_eq!(classify(ffi::SQLITE_BUSY), State::Unknown);
}

#[test]
fn probes_a_healthy_store_whose_path_carries_reserved_characters() {
    let (_dir, root) = tempdir();
    // Windows allows no `?` in a name; `%` is reserved in a store address too.
    let home = root.join(if cfg!(windows) {
        "guard%home#1"
    } else {
        "guard?home#1"
    });
    fs::create_dir(&home).expect("home");
    let path = home.join("guard.db");
    healthy_store(&path);

    assert_eq!(
        bounded_probe(&path, Instant::now() + WAIT, WAIT),
        State::Healthy
    );
}

#[test]
#[cfg(unix)]
fn follows_directory_aliases_but_rejects_database_symlinks() {
    let (_dir, root) = tempdir();
    let home = root.join("home");
    fs::create_dir(&home).expect("home");
    healthy_store(&home.join("guard.db"));
    let alias = root.join("alias");
    std::os::unix::fs::symlink(&home, &alias).expect("directory symlink");
    std::os::unix::fs::symlink(home.join("guard.db"), home.join("linked.db"))
        .expect("database symlink");

    assert_eq!(
        bounded_probe(&alias.join("guard.db"), Instant::now() + WAIT, WAIT),
        State::Healthy
    );
    assert_eq!(
        bounded_probe(&alias.join("linked.db"), Instant::now() + WAIT, WAIT),
        State::Unknown
    );
}

#[test]
fn probes_a_file_that_is_not_a_database_as_fatal() {
    let (_dir, root) = tempdir();
    let path = root.join("guard.db");
    fs::write(&path, b"not a sqlite database, padded past the header size").expect("write");

    assert_eq!(
        bounded_probe(&path, Instant::now() + WAIT, WAIT),
        State::Fatal
    );
}

#[test]
fn probes_a_missing_store_as_unknown() {
    let (_dir, root) = tempdir();
    assert_eq!(
        bounded_probe(&root.join("missing.db"), Instant::now() + WAIT, WAIT),
        State::Unknown
    );
}

#[test]
fn two_stable_fatal_probes_with_a_writable_home_prove_the_store_unusable() {
    let (_dir, root) = tempdir();
    let path = root.join("guard.db");
    fs::write(&path, b"store").expect("write");

    let detail = detail(&path, |_path| State::Fatal, || true);

    assert_eq!(
        detail,
        Detail {
            proven_unusable: true,
            first_state: State::Fatal,
            second_state: Some(State::Fatal),
            guard_home_accepts_write: Some(true),
            identity_stable: true,
        }
    );
}

#[test]
fn a_store_that_turns_healthy_on_the_second_probe_is_not_proven() {
    let (_dir, root) = tempdir();
    let path = root.join("guard.db");
    let mut probes = [State::Fatal, State::Healthy].into_iter();

    let detail = detail(
        &path,
        |_path| probes.next().unwrap_or(State::Unknown),
        || true,
    );

    assert!(!detail.proven_unusable);
    assert_eq!(detail.second_state, Some(State::Healthy));
}

#[test]
fn a_sidecar_rewritten_during_the_probe_refuses_proof() {
    let (_dir, root) = tempdir();
    let path = root.join("guard.db");
    fs::write(&path, b"store").expect("store");
    let wal = suffixed(&path, "-wal");
    fs::write(&wal, b"first").expect("wal");
    let mut probes = 0;

    let detail = detail(
        &path,
        |_path| {
            probes += 1;
            fs::write(&wal, b"other, longer").expect("rewrite");
            State::Fatal
        },
        || true,
    );

    assert_eq!(probes, 1);
    assert!(!detail.proven_unusable && !detail.identity_stable);
    assert_eq!(detail.second_state, None);
}

#[test]
fn a_home_that_refuses_writes_is_never_proof_of_corruption() {
    let (_dir, root) = tempdir();
    let path = root.join("guard.db");
    let mut probes = 0;

    let detail = detail(
        &path,
        |_path| {
            probes += 1;
            State::Fatal
        },
        || false,
    );

    assert_eq!(probes, 1);
    assert!(!detail.proven_unusable);
    assert_eq!(detail.guard_home_accepts_write, Some(false));
}

#[test]
fn io_and_unknown_first_probes_stop_before_the_write_check() {
    let (_dir, root) = tempdir();
    let path = root.join("guard.db");
    for state in [State::Io, State::Unknown, State::Healthy] {
        let detail = detail(&path, |_path| state, || panic!("write probe ran"));
        assert!(!detail.proven_unusable && detail.identity_stable);
        assert_eq!(detail.first_state, state);
        assert_eq!(detail.second_state, None);
    }
}

#[test]
fn command_proves_a_corrupt_store_and_leaves_no_write_probe() {
    let (_dir, root) = tempdir();
    let path = root.join("guard.db");
    fs::write(&path, b"not a sqlite database, padded past the header size").expect("write");

    let answer = answer(&json!({
        "schema": "sqlite-store-probe.v1",
        "op": "detail",
        "path": text(&path),
        "guard_home": text(&root),
        "wait_seconds": 1.0,
    }));

    assert_eq!(
        answer,
        json!({
            "proven_unusable": true,
            "first_state": "fatal",
            "second_state": "fatal",
            "guard_home_accepts_write": true,
            "identity_stable": true,
        })
    );
    let leftovers: Vec<_> = fs::read_dir(&root)
        .expect("read home")
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("storage-probe-")
        })
        .collect();
    assert!(leftovers.is_empty());
}

#[test]
fn restores_a_healthy_quarantined_store_with_its_sidecars() {
    let (_dir, root) = tempdir();
    let destination = root.join("guard.db");
    let quarantined = root.join("guard.db.corrupt-1");
    healthy_store(&quarantined);
    fs::write(suffixed(&quarantined, "-shm"), b"").expect("shm");

    let answer = answer(&json!({
        "schema": "sqlite-store-probe.v1",
        "op": "restore",
        "path": text(&destination),
        "quarantined": text(&quarantined),
        "wait_seconds": 1.0,
    }));

    assert_eq!(answer, json!({"restored": true}));
    assert!(destination.is_file() && !quarantined.exists());
    assert!(suffixed(&destination, "-shm").exists());
}

#[test]
fn never_restores_over_an_existing_store_or_a_corrupt_one() {
    let (_dir, root) = tempdir();
    let destination = root.join("guard.db");
    let quarantined = root.join("guard.db.corrupt-1");
    healthy_store(&quarantined);
    fs::write(&destination, b"").expect("destination");
    assert!(!restore(&destination, &quarantined, WAIT));
    assert!(quarantined.exists());

    fs::remove_file(&destination).expect("remove");
    fs::write(
        &quarantined,
        b"not a sqlite database, padded past the header size",
    )
    .expect("corrupt");
    assert!(!restore(&destination, &quarantined, WAIT));
    assert!(quarantined.exists() && !destination.exists());
}

#[test]
fn restore_keeps_both_stores_when_the_target_sidecar_already_exists() {
    let (_dir, root) = tempdir();
    let destination = root.join("guard.db");
    let quarantined = root.join("guard.db.corrupt-1");
    healthy_store(&quarantined);
    let wal = suffixed(&quarantined, "-wal");
    fs::write(&wal, b"").expect("wal");
    let shm = suffixed(&quarantined, "-shm");
    fs::write(&shm, b"").expect("shm");
    let blocked = suffixed(&destination, "-shm");
    fs::write(&blocked, b"existing sidecar").expect("blocked");

    assert!(!restore(&destination, &quarantined, WAIT));

    assert!(quarantined.is_file() && wal.exists() && shm.exists());
    assert!(!destination.exists() && !suffixed(&destination, "-wal").exists());
    assert_eq!(fs::read(blocked).expect("sidecar"), b"existing sidecar");
}

#[test]
fn command_refuses_malformed_requests() {
    let base = json!({
        "schema": "sqlite-store-probe.v1",
        "op": "detail",
        "path": "/tmp/guard.db",
        "guard_home": "/tmp",
        "wait_seconds": 1.0,
    });
    let with = |key: &str, value: Value| {
        let mut request = base.clone();
        request[key] = value;
        request.to_string()
    };
    let mut no_home = base.clone();
    if let Some(object) = no_home.as_object_mut() {
        object.remove("guard_home");
    }
    for request in [
        "not json".to_owned(),
        with("schema", json!("other")),
        with("op", json!("delete")),
        with("path", json!("guard.db")),
        with("guard_home", json!("relative")),
        with("quarantined", json!("/tmp/q")),
        with("wait_seconds", json!(0.0)),
        with("wait_seconds", json!(-1.0)),
        with("extra", json!(1)),
        no_home.to_string(),
    ] {
        assert_eq!(
            run_command(request.as_bytes()),
            Err("sqlite_store_probe_request_invalid".to_owned()),
            "{request}"
        );
    }
}
