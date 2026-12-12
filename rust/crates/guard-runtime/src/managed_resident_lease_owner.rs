#![forbid(unsafe_code)]

use std::io::Write;
use std::path::PathBuf;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant};

use super::LeaseIdentity;

pub(super) fn deadline_for_timeout(timeout: Duration) -> Result<Instant, String> {
    if timeout.is_zero() {
        return Err("native_client_deadline_exceeded".to_owned());
    }
    Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| "native_client_deadline_exceeded".to_owned())
}

struct Heartbeat {
    stop: Sender<Option<Instant>>,
    worker: thread::JoinHandle<()>,
}

impl Heartbeat {
    fn start(
        interval: Duration,
        mut renew: impl FnMut() -> bool + Send + 'static,
        cleanup: impl FnOnce(Option<Instant>) + Send + 'static,
    ) -> Self {
        let (stop, receiver) = mpsc::channel();
        let worker = thread::spawn(move || {
            let deadline = loop {
                match receiver.recv_timeout(interval) {
                    Ok(deadline) => break Some(deadline),
                    Err(RecvTimeoutError::Disconnected) => break None,
                    Err(RecvTimeoutError::Timeout) => {
                        if !renew() {
                            // The request still owns the lease after a failed renewal.
                            break receiver.recv().ok();
                        }
                    }
                }
            };
            if let Some(deadline) = deadline {
                cleanup(deadline);
            }
        });
        Self { stop, worker }
    }

    fn stop(self, deadline: Option<Instant>, wait: bool) {
        let _ = self.stop.send(deadline);
        if wait {
            let _ = self.worker.join();
        }
    }
}

struct LeaseCleanup {
    directory: PathBuf,
    path: PathBuf,
    private_root: PathBuf,
    identity: LeaseIdentity,
}

pub(in crate::managed_resident) struct ClientLease {
    #[cfg(test)]
    pub(super) path: PathBuf,
    heartbeat: Option<Heartbeat>,
    deadline: Option<Instant>,
    wait_for_cleanup: bool,
    // The resident the last request of this lease reached, so a long-lived
    // client (a stream) can ask it again without rediscovering the home.
    warm: std::sync::Mutex<Option<WarmResident>>,
}

/// A resident of this client's own runtime that answered a request made under
/// this lease. Only a hint: the next request still checks the process, its
/// endpoint identity and the token handshake, and discovers the home again
/// when any of that fails.
#[derive(Clone)]
pub(in crate::managed_resident) struct WarmResident {
    pub(in crate::managed_resident) scope: PathBuf,
    pub(in crate::managed_resident) state: crate::resident_state::ResidentState,
}

impl ClientLease {
    pub(super) fn new(
        directory: PathBuf,
        path: PathBuf,
        private_root: PathBuf,
        identity: LeaseIdentity,
        contents: String,
    ) -> Self {
        let heartbeat_directory = directory.clone();
        let heartbeat_path = path.clone();
        let heartbeat_private_root = private_root.clone();
        #[cfg(test)]
        let test_path = path.clone();
        let cleanup = LeaseCleanup {
            directory,
            path,
            private_root,
            identity,
        };
        let renew = move || {
            if let Ok(Some(directory_lock)) =
                super::acquire_directory_lock(&heartbeat_directory, &heartbeat_private_root)
            {
                let Ok(mut file) = crate::resident_state::private_file(
                    &heartbeat_path,
                    false,
                    &heartbeat_private_root,
                ) else {
                    return false;
                };
                // Preserve renewal/expiry serialization and flush outside the lock.
                let wrote = file.write_all(contents.as_bytes());
                drop(directory_lock);
                if wrote.and_then(|()| file.sync_all()).is_err() {
                    return false;
                }
            }
            true
        };
        let heartbeat = Heartbeat::start(super::LEASE_HEARTBEAT, renew, move |deadline| {
            if let Some(_lock) = cleanup.lock(deadline) {
                let _ = cleanup.identity.remove_if_same(&cleanup.path);
            }
        });
        Self {
            #[cfg(test)]
            path: test_path,
            heartbeat: Some(heartbeat),
            deadline: None,
            wait_for_cleanup: true,
            warm: std::sync::Mutex::new(None),
        }
    }

    pub(in crate::managed_resident) fn take_warm(&self) -> Option<WarmResident> {
        self.warm.lock().ok().and_then(|mut warm| warm.take())
    }

    pub(in crate::managed_resident) fn keep_warm(&self, resident: WarmResident) {
        if let Ok(mut warm) = self.warm.lock() {
            *warm = Some(resident);
        }
    }

    pub(super) fn with_deadline(mut self, deadline: Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }

    pub(in crate::managed_resident) fn finish_in_background(mut self) -> Self {
        self.wait_for_cleanup = false;
        self
    }
}

impl LeaseCleanup {
    fn lock(&self, deadline: Option<Instant>) -> Option<super::LeaseDirectoryLock> {
        let now = Instant::now();
        match deadline {
            // An expired one-shot can still remove its own lease if the lock
            // is immediately available. Busy leases remain fail-closed until
            // the existing identity/liveness reclamation path handles them.
            Some(deadline) if deadline <= now => {
                super::acquire_directory_lock(&self.directory, &self.private_root)
                    .ok()
                    .flatten()
            }
            Some(deadline) => super::acquire_directory_lock_until(
                &self.directory,
                &self.private_root,
                deadline.min(now + super::LEASE_CLEANUP_RETRY_BUDGET),
            )
            .ok(),
            None => super::acquire_directory_lock_with_retry(
                &self.directory,
                &self.private_root,
                super::LEASE_CLEANUP_RETRY_BUDGET,
            )
            .ok(),
        }
    }
}

impl Drop for ClientLease {
    fn drop(&mut self) {
        if let Some(heartbeat) = self.heartbeat.take() {
            heartbeat.stop(self.deadline, self.wait_for_cleanup);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Instant;

    #[test]
    fn stopping_idle_heartbeat_wakes_worker_without_waiting_for_refresh() {
        let renewals = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&renewals);
        let heartbeat = Heartbeat::start(
            Duration::from_secs(5),
            move || {
                count.fetch_add(1, Ordering::SeqCst);
                true
            },
            |_| {},
        );
        let started = Instant::now();
        heartbeat.stop(None, true);
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(renewals.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn background_cleanup_follows_an_in_flight_renewal_without_blocking_stop() {
        let (renewing, started) = mpsc::channel();
        let (release, blocked) = mpsc::channel();
        let (cleaned, finished) = mpsc::channel();
        let heartbeat = Heartbeat::start(
            Duration::from_millis(1),
            move || {
                renewing.send(()).unwrap();
                blocked.recv().unwrap();
                false
            },
            move |deadline| cleaned.send(deadline).unwrap(),
        );
        started.recv_timeout(Duration::from_secs(2)).unwrap();
        let deadline = Instant::now();
        let (stopped, returned) = mpsc::channel();
        let worker = thread::spawn(move || {
            heartbeat.stop(Some(deadline), false);
            stopped.send(()).unwrap();
        });
        let returned_while_renewing = returned.recv_timeout(Duration::from_secs(2));
        let cleaned_while_renewing = finished.try_recv().is_ok();
        release.send(()).unwrap();
        worker.join().unwrap();
        assert!(returned_while_renewing.is_ok());
        assert!(!cleaned_while_renewing);
        assert_eq!(
            finished.recv_timeout(Duration::from_secs(2)),
            Ok(Some(deadline))
        );
    }
}
