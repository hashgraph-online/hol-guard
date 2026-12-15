//! The resident's own driver for the workflow-capability store (GSB-T124).
//!
//! The store runs an operation twice. A plan runs it in a transaction that
//! is rolled back and reports the control writes it needs. Once those
//! writes are saved, a commit runs it again and must reproduce them
//! exactly. The Python store drives the same exchange; this copy lets the
//! resident issue and consume mission grants itself. Both hold the same
//! authority lock and read the same control entry, so they never
//! interleave.
//!
//! The signing key and the control entry are read only from the Guard vault.
//! A home whose key lives only in a system keyring has no vault key here.
//! Every operation then fails closed: nothing is issued and nothing is
//! released.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding};
use rusqlite::{Connection, Transaction, TransactionBehavior};
use serde_json::{Map, Value};

use crate::encrypted_secret_store::EncryptedFileSecretStore;
use crate::guard_store_args::Args;
use crate::guard_store_db::StoreError;
use crate::guard_store_wfcap_wire as wire;
use crate::policy_integrity_resolver::{build_scoped_secret_ref, existing_vault_material};

const CONTROL_REF: &str = "guard-workflow-capability-control";
const LOCK_FILE: &str = "workflow-capability-authority.lock";
/// A held effect waits on this lock, so the wait is short. A busy lock
/// leaves the effect held.
const LOCK_WAIT: Duration = Duration::from_secs(5);
const LOCK_POLL: Duration = Duration::from_millis(50);
/// `_MAX_PLAN_ATTEMPTS` in the Python store.
const ATTEMPTS: usize = 3;
const STALE: &str = "native_guard_store_capability_plan_stale";

/// Why an operation did not complete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DriveError {
    /// The store refused it, with the capability code.
    Refused(String),
    /// The vault, the lock or the database was not available.
    Unavailable(&'static str),
}

pub(crate) type DriveResult = Result<Value, DriveError>;

/// `now` in the store's timestamp form, `YYYY-MM-DDTHH:MM:SS.ffffffZ`.
pub(crate) fn timestamp(unix: i64) -> Option<String> {
    let at = chrono::DateTime::<chrono::Utc>::from_timestamp(unix, 0)?;
    Some(at.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string())
}

/// Run `op` with `arguments` at `now` against the store `connection` opens
/// under `guard_home`. `connection` must have no transaction open.
pub(crate) fn run(
    connection: &Connection,
    guard_home: &Path,
    op: &str,
    now: &str,
    arguments: Map<String, Value>,
) -> DriveResult {
    let home =
        resolved(guard_home).ok_or(DriveError::Unavailable("capability_home_unavailable"))?;
    let material = existing_vault_material(&home)
        .ok_or(DriveError::Unavailable("capability_key_unavailable"))?;
    let _lock = lock(&home)?;
    let mut vault = EncryptedFileSecretStore::new(&home);
    let control = build_scoped_secret_ref(CONTROL_REF, &home);
    let mut wire_args = arguments;
    wire_args.insert("op".to_owned(), Value::from(op));
    wire_args.insert("now".to_owned(), Value::from(now));
    wire_args.insert(
        "key_b64".to_owned(),
        Value::from(Base64::encode_string(&material.raw_key)),
    );
    wire_args.insert("key_id".to_owned(), Value::from(material.key_id.clone()));
    for _ in 0..ATTEMPTS {
        let original = vault.get_secret(&control);
        wire_args.insert(
            "control_blob".to_owned(),
            original.clone().map_or(Value::Null, Value::from),
        );
        let plan = planned(connection, &wire_args)?;
        let writes = strings(&plan["writes"]);
        persist(&mut vault, &control, &writes)?;
        if plan["ok"] != Value::Bool(true) {
            return Err(refusal(&plan["error"]));
        }
        if plan["commit"] != Value::Bool(true) {
            return Ok(plan["result"].clone());
        }
        let mut commit_args = wire_args.clone();
        commit_args.insert("plan_writes".to_owned(), plan["writes"].clone());
        commit_args.insert("plan_post_writes".to_owned(), plan["post_writes"].clone());
        match committed(connection, &commit_args) {
            Ok(done) => {
                persist(&mut vault, &control, &strings(&done["post_writes"]))?;
                return Ok(done["result"].clone());
            }
            Err(StoreError::Invalid(STALE)) => {
                // The plan never committed, so the control it saved has no
                // ledger entry: put back the last one that has.
                if let Some(baseline) = original.or_else(|| writes.first().cloned()) {
                    persist(&mut vault, &control, &[baseline])?;
                }
            }
            Err(_) => return Err(DriveError::Unavailable("capability_store_unavailable")),
        }
    }
    Err(DriveError::Refused("capability_plan_stale".to_owned()))
}

fn resolved(guard_home: &Path) -> Option<PathBuf> {
    Some(crate::grok_executable_paths::strip_verbatim(
        guard_home.canonicalize().ok()?,
    ))
}

/// The authority lock the Python store holds for the same exchange.
fn lock(home: &Path) -> Result<File, DriveError> {
    const BUSY: DriveError = DriveError::Unavailable("capability_authority_busy");
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(home.join(LOCK_FILE))
        .map_err(|_| BUSY)?;
    let deadline = Instant::now() + LOCK_WAIT;
    loop {
        if fs2::FileExt::try_lock_exclusive(&file).is_ok() {
            return Ok(file);
        }
        if Instant::now() >= deadline {
            return Err(BUSY);
        }
        thread::sleep(LOCK_POLL);
    }
}

/// The plan, in a transaction that is always rolled back.
fn planned(connection: &Connection, args: &Map<String, Value>) -> Result<Value, DriveError> {
    let transaction = Transaction::new_unchecked(connection, TransactionBehavior::Immediate)
        .map_err(|_| DriveError::Unavailable("capability_store_unavailable"))?;
    let plan = wire::plan(&transaction, &Args(args));
    drop(transaction);
    plan.map_err(|_| DriveError::Unavailable("capability_store_unavailable"))
}

fn committed(connection: &Connection, args: &Map<String, Value>) -> Result<Value, StoreError> {
    let transaction = Transaction::new_unchecked(connection, TransactionBehavior::Immediate)?;
    let done = wire::commit(&transaction, &Args(args))?;
    transaction.commit()?;
    Ok(done)
}

/// Save each control write and read it back, in order.
fn persist(
    vault: &mut EncryptedFileSecretStore,
    control: &str,
    writes: &[String],
) -> Result<(), DriveError> {
    for encoded in writes {
        let saved = vault.set_secret(control, encoded).is_ok()
            && vault.get_secret(control).as_deref() == Some(encoded.as_str());
        if !saved {
            return Err(DriveError::Unavailable("capability_control_unavailable"));
        }
    }
    Ok(())
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn refusal(error: &Value) -> DriveError {
    match error.get("code").and_then(Value::as_str) {
        Some(code) => DriveError::Refused(code.to_owned()),
        None => DriveError::Unavailable("capability_store_unavailable"),
    }
}
