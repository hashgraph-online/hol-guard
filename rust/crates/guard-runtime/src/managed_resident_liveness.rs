//! Liveness watchers that end a managed resident once both its owner and its
//! supervisor are gone.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use super::{lease, shutdown_requested};
use crate::resident_state::process_start_marker;

pub(super) fn managed_owner_liveness(
    state_base: &Path,
    owner_process_id: u32,
    owner_start_marker: String,
    runtime_digest: &str,
) -> Arc<AtomicBool> {
    let alive = Arc::new(AtomicBool::new(true));
    let watcher_alive = Arc::clone(&alive);
    let base = state_base.to_owned();
    let digest = runtime_digest.to_owned();
    thread::spawn(move || {
        let mut no_lease_since = None;
        loop {
            if shutdown_requested() {
                watcher_alive.store(false, Ordering::Release);
                break;
            }
            let owner_alive = process_start_marker(owner_process_id)
                .is_ok_and(|actual| actual == owner_start_marker);
            // Only clients of this runtime keep an ownerless resident alive.
            // A newer runtime's clients must not pin an older resident that
            // holds the home-wide owner lock and blocks their own resident.
            let poll_interval = if owner_alive || lease::any_live(&base, &digest) {
                no_lease_since = None;
                Duration::from_millis(250)
            } else {
                let started = no_lease_since.get_or_insert_with(Instant::now);
                if started.elapsed() >= lease::LEASE_EXPIRY {
                    watcher_alive.store(false, Ordering::Release);
                    break;
                }
                Duration::from_millis(50)
            };
            thread::sleep(poll_interval);
        }
    });
    alive
}

pub(super) fn combine_liveness(
    state_base: &Path,
    owner_process_id: u32,
    owner_start_marker: String,
    runtime_digest: &str,
) -> Arc<AtomicBool> {
    let owner_alive = managed_owner_liveness(
        state_base,
        owner_process_id,
        owner_start_marker,
        runtime_digest,
    );
    let supervisor_alive = crate::resident_stdin_liveness();
    let combined = Arc::new(AtomicBool::new(true));
    let combined_watcher = Arc::clone(&combined);
    thread::spawn(move || {
        while owner_alive.load(Ordering::Acquire) && supervisor_alive.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(100));
        }
        combined_watcher.store(false, Ordering::Release);
    });
    combined
}
