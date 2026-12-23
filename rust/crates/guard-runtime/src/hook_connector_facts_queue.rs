//! Run advisory connector resolution within the queue write's remaining budget.

use std::sync::{
    atomic::{AtomicUsize, Ordering},
    mpsc,
};
use std::time::{Duration, Instant};

use guard_contracts::{GuardStoreRequestV1, LocalCliHookRequestV1, LOCAL_CLI_HOOK_REQUEST_SCHEMA};

use super::LookupAsk;
use crate::guard_store_native_review_queue::{LOOKUP_BUSY_TIMEOUT_MS, WRITE_RESERVE_MS};
use crate::hook_direct::saved_decision::review_queue::connector::{queued_lookup, Connector};

/// A stalled filesystem must not leave an unbounded number of lookups in flight.
static ACTIVE: AtomicUsize = AtomicUsize::new(0);
const MAX_WORKERS: usize = 4;

struct Permit;
impl Drop for Permit {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, Ordering::Release);
    }
}

fn within<T: Send + 'static>(
    deadline: Instant,
    work: impl FnOnce() -> Option<T> + Send + 'static,
) -> Option<T> {
    ACTIVE
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |active| {
            (active < MAX_WORKERS).then_some(active + 1)
        })
        .ok()?;
    let permit = Permit;
    let (send, reply) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("review-connector".to_owned())
        .spawn(move || {
            let _permit = permit;
            if Instant::now() < deadline {
                let _ = send.send(work());
            }
        })
        .ok()?;
    reply
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .ok()
        .flatten()
}

fn bind_store(
    store: &GuardStoreRequestV1,
) -> impl FnOnce(LookupAsk) -> LocalCliHookRequestV1 + 'static {
    let request_id = format!("local-cli-hook-{}", store.request_id);
    let store_path = store.store_path.clone();
    let guard_home = store.guard_home.clone();
    let source = store.source.clone();
    let busy_timeout_ms = store
        .busy_timeout_ms
        .saturating_sub(WRITE_RESERVE_MS)
        .clamp(1, LOOKUP_BUSY_TIMEOUT_MS);
    move |launch| LocalCliHookRequestV1 {
        schema: LOCAL_CLI_HOOK_REQUEST_SCHEMA.to_owned(),
        request_id,
        store_path,
        guard_home,
        source,
        busy_timeout_ms,
        command: launch.command,
        cwd: launch.cwd,
        home_dir: launch.home_dir,
        user_home: launch.user_home,
        env: launch.env,
        current_action: "review".to_owned(),
        current_reason_code: None,
        grant_allowed: true,
    }
}

impl LookupAsk {
    #[cfg(test)]
    pub(crate) fn request(self, store: &GuardStoreRequestV1) -> LocalCliHookRequestV1 {
        bind_store(store)(self)
    }

    pub(crate) fn lookup(self, store: &GuardStoreRequestV1, budget_ms: u64) -> Option<Connector> {
        let deadline = Instant::now() + Duration::from_millis(budget_ms);
        // Only the store identity belongs in this advisory job. Its arguments can
        // contain the notice signing key and stay in the queue thread.
        let bind = bind_store(store);
        within(deadline, move || {
            let mut request = bind(self.resolve()?);
            let left = u64::try_from(
                deadline
                    .saturating_duration_since(Instant::now())
                    .as_millis(),
            )
            .ok()?;
            if left == 0 {
                return None;
            }
            request.busy_timeout_ms = request.busy_timeout_ms.min(left);
            queued_lookup(&request)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stalled_lookup_releases_the_queue_thread() {
        let (release, blocked) = mpsc::channel();
        let answer = within(Instant::now() + Duration::from_millis(15), move || {
            blocked.recv().ok()
        });
        assert!(answer.is_none());
        let _ = release.send(());
    }
}
