//! `policy-integrity-key-mint --stdin`: the cross-process first mint of the
//! local policy-integrity signing key in the encrypted-file secret store.
//! Ported from `store_policy_integrity_key_mint.py`
//! (`mint_policy_integrity_key_once`).
//!
//! Processes that start together on a fresh Guard home can all find no key.
//! Without a lock each would mint its own and the last write would replace the
//! others, so a native verifier key derived from an earlier key would no longer
//! match the stored one. The mint therefore holds the same advisory lock file
//! Python's mint holds (`.policy-integrity-key-mint.lock`, an exclusive `flock`)
//! and reads the store again under it: a key another process wrote wins.
//!
//! The request is `{"guard_home"}`. The answer names a state and never carries
//! the key, which the caller reads back from its own store:
//!
//! - `present`: a key is stored, whether this process or another one wrote it;
//! - `armed`: no readable key, but native controls were already armed with one
//!   this process cannot read, so no second signing key is minted;
//! - `busy`: the mint lock was not taken in time;
//! - `unavailable`: the store could not be read or written.
//!
//! Windows answers too. Python locks the first byte of each lock file there
//! (`msvcrt.locking`), and the exclusive `LockFileEx` range `fs2` takes covers
//! that byte, so each side waits for the other. The key ref is built from the
//! home as Python's `Path.resolve` spells it, without the `\\?\` prefix a
//! Windows canonical path carries.
//!
//! On Linux the request may add `"keyring": {"service_name"}` when Python's
//! store mirrors the desktop keyring (Secret Service) into the vault. The mint
//! then keeps that store's rules (`mirrored`), and talks to the keyring the way
//! Python's `keyring` library does (`keyring_linux`). Any other platform
//! answers such a request `unavailable`.

use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
#[path = "policy_integrity_keyring_linux.rs"]
mod keyring_linux;
#[cfg(any(target_os = "linux", all(test, unix)))]
#[path = "policy_integrity_key_mint_mirrored.rs"]
mod mirrored;

use serde::Deserialize;
use serde_json::json;

use crate::encrypted_secret_store::{b64url_encode, EncryptedFileSecretStore};
use crate::grok_executable_paths::strip_verbatim;
use crate::policy_integrity_resolver::{build_scoped_secret_ref, POLICY_INTEGRITY_KEY_REF};

pub(crate) const FEATURE: &str = "native-policy-integrity-key-mint-v1";
/// The same mint for the store that mirrors the Linux desktop keyring.
pub(crate) const KEYRING_FEATURE: &str = "native-policy-integrity-key-mint-secret-service-v1";
/// `_POLICY_INTEGRITY_SERVICE_NAME` (`store_base.py`), the only keyring
/// service this mint writes to.
const KEYRING_SERVICE_NAME: &str = "hol-guard.policy-integrity";
const COMMAND: &str = "policy-integrity-key-mint";
const MINT_LOCK_FILE_NAME: &str = ".policy-integrity-key-mint.lock";
/// One budget for both lock waits (the mint lock and the store's init lock),
/// kept well inside the caller's 15 s deadline for the whole request.
const MINT_LOCK_BUDGET: Duration = Duration::from_secs(4);
const MINT_LOCK_RETRY: Duration = Duration::from_millis(10);
/// The keyring's whole share of that deadline (up to three D-Bus exchanges),
/// after the lock budget.
#[cfg(target_os = "linux")]
const KEYRING_BUDGET: Duration = Duration::from_secs(6);
/// The lock `EncryptedFileSecretStore._ensure_ready` (`store_base.py`) holds
/// while it creates `secrets/key.bin`.
const SECRETS_DIRECTORY: &str = "secrets";
const KEY_INIT_LOCK_FILE_NAME: &str = ".key-init.lock";
const STORE_KEY_FILE_NAME: &str = "key.bin";
const MAX_REQUEST_BYTES: u64 = 8 * 1024;
const KEY_BYTES: usize = 32;
/// `NATIVE_RUNTIME_STATE_DIRECTORY` (`native_policy_snapshot_constants.py`).
const NATIVE_RUNTIME_STATE_DIRECTORY: &str = "native-runtime";
/// Files whose presence means native controls are armed with an existing key:
/// `AUTHORITY_FILE_NAME` (`native_command_control_authority.py`) and
/// `NATIVE_POLICY_VERIFIER_KEY_NAME`.
const ARMED_FILES: [&str; 2] = ["command-control-authority.v1.json", "policy-verifier.key"];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    guard_home: String,
    #[serde(default)]
    keyring: Option<KeyringRequest>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyringRequest {
    service_name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Minted {
    Present,
    Armed,
    Busy,
    Unavailable,
}

impl Minted {
    fn label(self) -> &'static str {
        match self {
            Self::Present => "present",
            Self::Armed => "armed",
            Self::Busy => "busy",
            Self::Unavailable => "unavailable",
        }
    }
}

pub(crate) fn is_command(command: &str) -> bool {
    command == COMMAND
}

pub(crate) fn run_command(reader: impl Read) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_REQUEST_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "policy_integrity_key_mint_request_unreadable".to_owned())?;
    if bytes.len() as u64 > MAX_REQUEST_BYTES {
        return Err("policy_integrity_key_mint_request_too_large".to_owned());
    }
    let request: Request = serde_json::from_slice(&bytes)
        .map_err(|_| "policy_integrity_key_mint_request_invalid".to_owned())?;
    if request.guard_home.is_empty()
        || request
            .keyring
            .as_ref()
            .is_some_and(|keyring| keyring.service_name != KEYRING_SERVICE_NAME)
    {
        return Err("policy_integrity_key_mint_request_invalid".to_owned());
    }
    let state = match request.keyring {
        Some(_) => mint_once_mirrored(Path::new(&request.guard_home)),
        None => mint_once(Path::new(&request.guard_home)),
    };
    serde_json::to_vec(&json!({"state": state.label()}))
        .map_err(|_| "policy_integrity_key_mint_response_encode_failed".to_owned())
}

/// The scoped key ref Python builds from `guard_home.expanduser().resolve()`.
fn resolved_home(guard_home: &Path) -> Option<PathBuf> {
    fs::create_dir_all(guard_home).ok()?;
    let canonical = fs::canonicalize(guard_home).ok()?;
    Some(strip_verbatim(canonical))
}

fn armed(home: &Path) -> bool {
    let state = home.join(NATIVE_RUNTIME_STATE_DIRECTORY);
    ARMED_FILES
        .iter()
        .any(|name| fs::symlink_metadata(state.join(name)).is_ok())
}

fn fresh_key() -> Option<String> {
    let mut raw = [0u8; KEY_BYTES];
    getrandom::fill(&mut raw).ok()?;
    Some(b64url_encode(&raw))
}

/// Owner-only, like the `0o600` lock file Python's mint creates.
fn lock_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
}

/// An exclusive `flock` on a lock file. The lock belongs to the open file, so
/// it is released when its last descriptor closes: dropping this one releases
/// it unless a descriptor from `Held::keep` is still open.
struct Held(#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))] File);

impl Held {
    /// A second descriptor of the held lock, which keeps it held after this
    /// one is dropped and until the second one is too.
    #[cfg(any(target_os = "linux", test))]
    fn keep(&self) -> Option<File> {
        self.0.try_clone().ok()
    }
}

/// Take `path` before `deadline`: `Busy` when another holder keeps it,
/// `Unavailable` when the lock file cannot be opened.
fn hold(path: &Path, deadline: Instant) -> Result<Held, Minted> {
    if Instant::now() >= deadline {
        return Err(Minted::Busy);
    }
    let lock = lock_options().open(path).map_err(|_| Minted::Unavailable)?;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Minted::Busy);
        }
        if fs2::FileExt::try_lock_exclusive(&lock).is_ok() {
            return Ok(Held(lock));
        }
        std::thread::sleep(MINT_LOCK_RETRY.min(remaining));
    }
}

/// Read the key under the mint lock, minting one only when none is stored and
/// native controls are not armed.
pub(crate) fn mint_once(guard_home: &Path) -> Minted {
    mint_once_until(guard_home, Instant::now() + MINT_LOCK_BUDGET)
}

pub(crate) fn mint_once_until(guard_home: &Path, deadline: Instant) -> Minted {
    with_mint_lock(guard_home, deadline, |home, deadline, _| {
        locked_mint(home, deadline)
    })
}

/// The mint for the Linux store that mirrors the desktop keyring.
#[cfg(target_os = "linux")]
fn mint_once_mirrored(guard_home: &Path) -> Minted {
    mint_once_mirrored_until(
        guard_home,
        Instant::now() + MINT_LOCK_BUDGET + KEYRING_BUDGET,
    )
}

#[cfg(target_os = "linux")]
pub(crate) fn mint_once_mirrored_until(guard_home: &Path, deadline: Instant) -> Minted {
    let lock_deadline = deadline.min(Instant::now() + MINT_LOCK_BUDGET);
    with_mint_lock(guard_home, lock_deadline, |home, lock_deadline, held| {
        let primary = keyring_linux::SecretServiceKeyring {
            service_name: KEYRING_SERVICE_NAME.to_owned(),
            deadline: deadline.min(Instant::now() + KEYRING_BUDGET),
            mint_lock: held.keep(),
        };
        locked_mint_mirrored(home, lock_deadline, &primary)
    })
}

/// Read with the same one-second, no-unlock budget as Python's mirrored store.
#[cfg(target_os = "linux")]
pub(super) fn read_mirrored_key(key_ref: &str, deadline: Instant) -> Result<Option<String>, ()> {
    let primary = keyring_linux::SecretServiceKeyring {
        service_name: KEYRING_SERVICE_NAME.to_owned(),
        deadline: deadline.min(Instant::now() + Duration::from_secs(1)),
        mint_lock: None,
    };
    primary.read_unique(key_ref)
}

#[cfg(not(target_os = "linux"))]
fn mint_once_mirrored(_guard_home: &Path) -> Minted {
    Minted::Unavailable
}

fn with_mint_lock(
    guard_home: &Path,
    deadline: Instant,
    mint: impl FnOnce(&Path, Instant, &Held) -> Minted,
) -> Minted {
    if Instant::now() >= deadline {
        return Minted::Busy;
    }
    let Some(home) = resolved_home(guard_home) else {
        return Minted::Unavailable;
    };
    match hold(&home.join(MINT_LOCK_FILE_NAME), deadline) {
        Ok(held) => mint(&home, deadline, &held),
        Err(state) => state,
    }
}

/// The keyring mint under the mint lock, after the vault is ready.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn locked_mint_mirrored(home: &Path, deadline: Instant, primary: &dyn mirrored::Primary) -> Minted {
    let key_ref = build_scoped_secret_ref(POLICY_INTEGRITY_KEY_REF, home);
    let mut store = EncryptedFileSecretStore::new(home);
    if let Err(state) = store_ready(home, &mut store, deadline) {
        return state;
    }
    mirrored::mint(home, &key_ref, &mut store, primary)
}

/// Load or create the store's encryption key under the lock Python's store
/// holds for it, so a fresh home never gets two `key.bin` files, one of which
/// would leave the other's secrets unreadable.
///
/// A damaged `key.bin` yields a terminal `busy` reply. The compatibility
/// caller must leave it in place because other secrets may depend on it.
fn store_ready(
    home: &Path,
    store: &mut EncryptedFileSecretStore,
    deadline: Instant,
) -> Result<(), Minted> {
    if Instant::now() >= deadline {
        return Err(Minted::Busy);
    }
    let secrets = home.join(SECRETS_DIRECTORY);
    fs::create_dir_all(&secrets).map_err(|_| Minted::Unavailable)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&secrets, fs::Permissions::from_mode(0o700))
            .map_err(|_| Minted::Unavailable)?;
    }
    let _init = hold(&secrets.join(KEY_INIT_LOCK_FILE_NAME), deadline)?;
    match fs::read(secrets.join(STORE_KEY_FILE_NAME)) {
        Ok(bytes) if bytes.trim_ascii().is_empty() => return Err(Minted::Busy),
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(Minted::Busy),
    }
    store.ensure_ready_with_key_init_lock().map_err(|error| {
        if error.kind() == std::io::ErrorKind::InvalidData {
            Minted::Busy
        } else {
            Minted::Unavailable
        }
    })
}

fn locked_mint(home: &Path, deadline: Instant) -> Minted {
    let key_ref = build_scoped_secret_ref(POLICY_INTEGRITY_KEY_REF, home);
    let mut store = EncryptedFileSecretStore::new(home);
    if let Err(state) = store_ready(home, &mut store, deadline) {
        return state;
    }
    if store.get_secret(&key_ref).is_some() {
        return Minted::Present;
    }
    if armed(home) {
        return Minted::Armed;
    }
    if !store.entry_is_absent(&key_ref) {
        // An existing unreadable entry must not trigger a compatibility mint.
        return Minted::Busy;
    }
    if Instant::now() >= deadline {
        return Minted::Busy;
    }
    let Some(key) = fresh_key() else {
        return Minted::Unavailable;
    };
    if store.set_secret(&key_ref, &key).is_err() {
        return Minted::Unavailable;
    }
    if store.get_secret(&key_ref).is_some() {
        Minted::Present
    } else {
        Minted::Unavailable
    }
}

/// Keep an existing Secret Service copy of the integrity control state in
/// step with the encrypted vault. Python's mirrored backend prefers that
/// primary copy on the next read, so a vault-only generation advance would be
/// rolled back when the Python store refreshes it. With no Secret Service on
/// the bus the vault is marked as the preferred copy instead, so a keyring
/// copy that reappears later cannot replace the newer vault generation.
#[cfg(target_os = "linux")]
pub(crate) fn mirror_existing_control_state(
    home: &Path,
    vault: &mut EncryptedFileSecretStore,
    control_ref: &str,
    state: &str,
) -> bool {
    let primary = keyring_linux::SecretServiceKeyring {
        service_name: KEYRING_SERVICE_NAME.to_owned(),
        deadline: Instant::now() + KEYRING_BUDGET,
        mint_lock: None,
    };
    let key_ref = build_scoped_secret_ref(POLICY_INTEGRITY_KEY_REF, home);
    if mirrored::vault_preferred(vault, &key_ref) {
        return true;
    }
    let writing = serde_json::from_str::<serde_json::Value>(state)
        .ok()
        .and_then(|state| state.get("generation").and_then(serde_json::Value::as_u64));
    mirrored::mirror_control_state(
        primary.existing(control_ref),
        writing,
        || mirrored::Primary::set(&primary, control_ref, state),
        || mirrored::prefer_vault(vault, &key_ref),
    )
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn mirror_existing_control_state(
    _home: &Path,
    _vault: &mut EncryptedFileSecretStore,
    _control_ref: &str,
    _state: &str,
) -> bool {
    true
}

#[cfg(test)]
#[path = "policy_integrity_key_mint_tests.rs"]
mod tests;
