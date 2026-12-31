//! The desktop keyring Python's `keyring` library writes the policy-integrity
//! signing key to on Linux: its Secret Service backend
//! (`keyring/backends/SecretService.py`).
//!
//! Items are read and written the way that backend does, so a key either side
//! stores is the key the other reads: the default collection, searched by
//! `{"service", "username"}`, created with the same label and attributes and
//! `replace = true`, as `text/plain`. The session is DH-encrypted, as
//! `secretstorage` negotiates it when it can, so the key never crosses the
//! session bus in the clear.
//!
//! The runtime never unlocks anything: a locked collection or item is an
//! error, which the mint answers `unavailable` for, and Python's own mint,
//! which may unlock it, runs instead. A Secret Service that asks to confirm
//! the creation of an item gets the same prompt `secretstorage`'s
//! `create_item` raises in Python's mint, which this write replaces, and the
//! call still ends at the deadline. A write that ends that way, or whose
//! prompt lost its connection before answering, may yet commit, so the mint
//! then answers `busy` and Python mints nothing. The write's thread keeps the
//! mint lock until it settles, so no later mint, native or Python, can adopt a
//! fresh key that this write would then replace.

use std::collections::HashMap;
use std::fs::File;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Instant;

use secret_service::blocking::SecretService;
use secret_service::EncryptionType;

use super::mirrored::{Existing, Primary, WriteFailure};

/// `KeyringBackend.appid` for the Python library's own items.
const APPLICATION: &str = "Python keyring library";
/// `secretstorage`'s default content type for a stored secret.
const CONTENT_TYPE: &str = "text/plain";
static UNIQUE_READ_RUNNING: AtomicBool = AtomicBool::new(false);

/// The lifecycle fast path may leave one read running after a timeout.
struct UniqueReadPermit;

impl UniqueReadPermit {
    fn acquire() -> Result<Self, ()> {
        UNIQUE_READ_RUNNING
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map(|_| Self)
            .map_err(|_| ())
    }
}

impl Drop for UniqueReadPermit {
    fn drop(&mut self) {
        UNIQUE_READ_RUNNING.store(false, Ordering::Release);
    }
}

/// The Secret Service items of one keyring service name. Every call must end
/// before `deadline`: a session bus that never answers is an error, so the
/// mint stays inside its caller's budget.
pub(super) struct SecretServiceKeyring {
    pub(super) service_name: String,
    pub(super) deadline: Instant,
    /// A descriptor of the held mint lock. Each write's thread carries its
    /// own copy and closes it when the write settles, so a write that outlives
    /// the mint keeps the lock held until then.
    pub(super) mint_lock: Option<File>,
}

fn attributes<'a>(service_name: &'a str, secret_id: &'a str) -> HashMap<&'a str, &'a str> {
    HashMap::from([("service", service_name), ("username", secret_id)])
}

impl SecretServiceKeyring {
    /// Run one D-Bus exchange on its own thread and give up at the deadline.
    /// A stalled thread is left to finish on its own, holding `keep` until it
    /// does. A call that never started is [`WriteFailure::Refused`]; one that
    /// started and gave no answer in time is [`WriteFailure::Unsettled`].
    fn bounded<T: Send + 'static>(
        &self,
        keep: Option<File>,
        call: impl FnOnce() -> Result<T, WriteFailure> + Send + 'static,
    ) -> Result<T, WriteFailure> {
        let wait = self
            .deadline
            .checked_duration_since(Instant::now())
            .ok_or(WriteFailure::Refused)?;
        let (sender, receiver) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("hol-guard-keyring".to_owned())
            .spawn(move || {
                let answer = call();
                drop(keep);
                let _ = sender.send(answer);
            })
            .map_err(|_| WriteFailure::Refused)?;
        match receiver.recv_timeout(wait) {
            Ok(answer) => answer,
            Err(_) => Err(WriteFailure::Unsettled),
        }
    }
}

fn read(service_name: &str, secret_id: &str, unique: bool) -> Result<Option<String>, ()> {
    let service = SecretService::connect(EncryptionType::Dh).map_err(|_| ())?;
    read_from(&service, service_name, secret_id, unique)
}

/// Read one item, telling a session bus with no Secret Service apart from a
/// service that could not give the item. Only a confirmed absence counts as
/// no service: no session bus, or a bus that says no one owns the Secret
/// Service name. A timeout, a failed session negotiation or a busy bus may
/// hide a keyring copy, so it reads as unreadable.
fn lookup(service_name: &str, secret_id: &str) -> Existing {
    let service = match SecretService::connect(EncryptionType::Dh) {
        Ok(service) => service,
        Err(error) => return connect_failure(&error),
    };
    match read_from(&service, service_name, secret_id, false) {
        Ok(Some(copy)) => Existing::Present(stored_generation(&copy)),
        Ok(None) => Existing::Absent,
        Err(()) => Existing::Unreadable,
    }
}

/// The control generation a keyring copy stores, when it is a control state.
fn stored_generation(copy: &str) -> Option<u64> {
    serde_json::from_str::<serde_json::Value>(copy)
        .ok()?
        .get("generation")?
        .as_u64()
}

/// The bus's own answers for a name nobody owns: the session bus is up but
/// no Secret Service is registered on it.
const ABSENT_SERVICE_ERRORS: [&str; 2] = [
    "org.freedesktop.DBus.Error.ServiceUnknown",
    "org.freedesktop.DBus.Error.NameHasNoOwner",
];

fn no_socket(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
    )
}

fn connect_failure(error: &secret_service::Error) -> Existing {
    use secret_service::Error as Service;
    use zbus::fdo::Error as Fdo;
    let absent = match error {
        Service::Unavailable => true,
        Service::ZbusFdo(Fdo::ServiceUnknown(_) | Fdo::NameHasNoOwner(_)) => true,
        Service::Zbus(zbus::Error::FDO(fdo)) => {
            matches!(**fdo, Fdo::ServiceUnknown(_) | Fdo::NameHasNoOwner(_))
        }
        Service::Zbus(zbus::Error::MethodError(name, _, _)) => {
            ABSENT_SERVICE_ERRORS.contains(&name.as_str())
        }
        // No session bus at all: no address to dial (a headless or SSH
        // session), or a bus socket that is not there. Any other I/O error
        // reached a bus and stays unreadable.
        Service::Zbus(zbus::Error::Address(_)) => true,
        Service::Zbus(zbus::Error::InputOutput(io)) => no_socket(io),
        // A TCP address may stand for several endpoints, and only the last
        // one's error is kept, so a refusal there does not prove absence.
        Service::Zbus(zbus::Error::Connection(io, address)) => {
            matches!(address.transport(), zbus::address::Transport::Unix(_)) && no_socket(io)
        }
        _ => false,
    };
    if absent {
        Existing::NoService
    } else {
        Existing::Unreadable
    }
}

fn read_from(
    service: &SecretService<'_>,
    service_name: &str,
    secret_id: &str,
    unique: bool,
) -> Result<Option<String>, ()> {
    let collection = service.get_default_collection().map_err(|_| ())?;
    if collection.is_locked().map_err(|_| ())? {
        return Err(());
    }
    let items = collection
        .search_items(attributes(service_name, secret_id))
        .map_err(|_| ())?;
    if unique && items.len() > 1 {
        return Err(());
    }
    let Some(item) = items.first() else {
        return Ok(None);
    };
    if item.is_locked().map_err(|_| ())? {
        return Err(());
    }
    let value = String::from_utf8(item.get_secret().map_err(|_| ())?).map_err(|_| ())?;
    if unique && value.is_empty() {
        return Err(());
    }
    Ok((!value.is_empty()).then_some(value))
}

/// A failure before the item is submitted, which nothing can commit.
fn refused<E>(_: E) -> WriteFailure {
    WriteFailure::Refused
}

/// How a submitted `CreateItem` failed. A prompt whose connection closed
/// before it answered left the outcome unknown; a dismissed prompt, or any
/// other error the service reports, created nothing.
fn create_failure(error: &secret_service::Error) -> WriteFailure {
    match error {
        secret_service::Error::PromptDisconnected => WriteFailure::Unsettled,
        _ => WriteFailure::Refused,
    }
}

fn write(service_name: &str, secret_id: &str, value: &str) -> Result<(), WriteFailure> {
    let service = SecretService::connect(EncryptionType::Dh).map_err(refused)?;
    let collection = service.get_default_collection().map_err(refused)?;
    if collection.is_locked().map_err(refused)? {
        return Err(WriteFailure::Refused);
    }
    let label = format!("Password for '{secret_id}' on '{service_name}'");
    let mut item_attributes = attributes(service_name, secret_id);
    item_attributes.insert("application", APPLICATION);
    collection
        .create_item(
            &label,
            item_attributes,
            value.as_bytes(),
            true,
            CONTENT_TYPE,
        )
        .map(|_| ())
        .map_err(|error| create_failure(&error))
}

impl SecretServiceKeyring {
    /// What the keyring holds for `secret_id`, within the deadline. A
    /// service that does not answer in time is unreadable, not absent.
    pub(super) fn existing(&self, secret_id: &str) -> Existing {
        let (service_name, secret_id) = (self.service_name.clone(), secret_id.to_owned());
        self.bounded(None, move || Ok(lookup(&service_name, &secret_id)))
            .unwrap_or(Existing::Unreadable)
    }

    pub(super) fn read_unique(&self, secret_id: &str) -> Result<Option<String>, ()> {
        self.read_item(secret_id, true)
    }

    fn read_item(&self, secret_id: &str, unique: bool) -> Result<Option<String>, ()> {
        let permit = if unique {
            Some(UniqueReadPermit::acquire()?)
        } else {
            None
        };
        let (service_name, secret_id) = (self.service_name.clone(), secret_id.to_owned());
        self.bounded(None, move || {
            let result = read(&service_name, &secret_id, unique);
            drop(permit);
            result.map_err(|()| WriteFailure::Refused)
        })
        .map_err(|_| ())
    }
}

impl Primary for SecretServiceKeyring {
    fn get(&self, secret_id: &str) -> Result<Option<String>, ()> {
        self.read_item(secret_id, false)
    }

    fn set(&self, secret_id: &str, value: &str) -> Result<(), WriteFailure> {
        let service_name = self.service_name.clone();
        let (secret_id, value) = (secret_id.to_owned(), value.to_owned());
        // A write never starts without a copy of the mint lock to outlive it.
        let keep = match &self.mint_lock {
            Some(lock) => Some(lock.try_clone().map_err(refused)?),
            None => None,
        };
        self.bounded(keep, move || write(&service_name, &secret_id, &value))
    }
}

#[cfg(test)]
mod tests {
    use super::{connect_failure, Existing, SecretServiceKeyring, UniqueReadPermit, WriteFailure};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    #[test]
    fn a_timed_out_lifecycle_read_keeps_its_permit_until_settled() {
        let keyring = SecretServiceKeyring {
            service_name: "fixture".to_owned(),
            deadline: Instant::now() + Duration::from_millis(100),
            mint_lock: None,
        };
        let permit = UniqueReadPermit::acquire().expect("first permit");
        let (release, wait) = mpsc::channel();
        let (finished, done) = mpsc::channel();
        let result = keyring.bounded(None, move || {
            wait.recv().unwrap();
            drop(permit);
            finished.send(()).unwrap();
            Ok(())
        });

        assert!(matches!(result, Err(WriteFailure::Unsettled)));
        assert!(UniqueReadPermit::acquire().is_err());
        release.send(()).unwrap();
        done.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(UniqueReadPermit::acquire().is_ok());
    }

    fn fixture_bus_address(path: &std::path::Path) -> zbus::Address {
        use zbus::address::transport::{Transport, Unix, UnixSocket};
        zbus::Address::new(Transport::Unix(Unix::new(UnixSocket::File(
            path.to_owned(),
        ))))
    }

    #[test]
    fn missing_and_refused_socket_connections_count_as_no_keyring() {
        use std::io::ErrorKind;
        use std::os::unix::net::UnixListener;

        // A socket path has a short limit that a long TMPDIR would pass.
        let root = tempfile::tempdir_in("/tmp").unwrap();
        let missing = root.path().join("missing.sock");
        let refused = root.path().join("refused.sock");
        // A bound socket remains after its listener closes, but cannot accept connections.
        drop(UnixListener::bind(&refused).unwrap());

        for (path, expected) in [
            (missing, ErrorKind::NotFound),
            (refused, ErrorKind::ConnectionRefused),
        ] {
            // Use an explicit disposable address, never the machine's session bus.
            let address = fixture_bus_address(&path);
            let builder = zbus::connection::Builder::address(address);
            let error = zbus::block_on(builder.build()).unwrap_err();
            assert!(matches!(&error, zbus::Error::Connection(io, _) if io.kind() == expected));
            assert!(matches!(
                connect_failure(&secret_service::Error::from(error)),
                Existing::NoService
            ));
        }
    }

    #[test]
    fn other_socket_connection_failures_are_unreadable() {
        use std::io::ErrorKind;
        use std::sync::Arc;

        let root = tempfile::tempdir().unwrap();
        let address = fixture_bus_address(&root.path().join("failure.sock"));
        for kind in [
            ErrorKind::PermissionDenied,
            ErrorKind::TimedOut,
            ErrorKind::ConnectionReset,
            ErrorKind::Other,
        ] {
            let error = zbus::Error::Connection(Arc::new(kind.into()), Box::new(address.clone()));
            assert!(matches!(
                connect_failure(&secret_service::Error::from(error)),
                Existing::Unreadable
            ));
        }
    }

    #[test]
    fn a_refused_network_address_does_not_prove_an_absent_keyring() {
        use std::io::ErrorKind;
        use std::sync::Arc;

        let address: zbus::Address = "tcp:host=127.0.0.1,port=1".parse().unwrap();
        for kind in [ErrorKind::ConnectionRefused, ErrorKind::NotFound] {
            let error = zbus::Error::Connection(Arc::new(kind.into()), Box::new(address.clone()));
            assert!(matches!(
                connect_failure(&secret_service::Error::from(error)),
                Existing::Unreadable
            ));
        }
    }

    #[test]
    fn only_a_confirmed_absent_service_counts_as_no_keyring() {
        assert!(matches!(
            connect_failure(&secret_service::Error::Unavailable),
            Existing::NoService
        ));
        for error in [
            zbus::fdo::Error::ServiceUnknown("org.freedesktop.secrets".to_owned()),
            zbus::fdo::Error::NameHasNoOwner("org.freedesktop.secrets".to_owned()),
        ] {
            assert!(matches!(
                connect_failure(&secret_service::Error::ZbusFdo(error.clone())),
                Existing::NoService
            ));
            assert!(matches!(
                connect_failure(&secret_service::Error::Zbus(zbus::Error::FDO(Box::new(
                    error
                )))),
                Existing::NoService
            ));
        }
        assert!(matches!(
            connect_failure(&secret_service::Error::ZbusFdo(zbus::fdo::Error::TimedOut(
                "bus busy".to_owned()
            ))),
            Existing::Unreadable
        ));
        for kind in [
            std::io::ErrorKind::NotFound,
            std::io::ErrorKind::ConnectionRefused,
        ] {
            let error = zbus::Error::InputOutput(std::sync::Arc::new(kind.into()));
            assert!(matches!(
                connect_failure(&secret_service::Error::Zbus(error)),
                Existing::NoService
            ));
        }
        assert!(matches!(
            connect_failure(&secret_service::Error::Zbus(zbus::Error::Address(
                "no session bus address".to_owned()
            ))),
            Existing::NoService
        ));
        let denied = zbus::Error::InputOutput(std::sync::Arc::new(
            std::io::ErrorKind::PermissionDenied.into(),
        ));
        assert!(matches!(
            connect_failure(&secret_service::Error::Zbus(denied)),
            Existing::Unreadable
        ));
        for error in [
            secret_service::Error::Crypto("negotiation failed"),
            secret_service::Error::Locked,
            secret_service::Error::PromptDisconnected,
        ] {
            assert!(matches!(connect_failure(&error), Existing::Unreadable));
        }
    }
}
