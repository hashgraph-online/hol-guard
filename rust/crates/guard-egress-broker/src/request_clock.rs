//! How long the broker itself spends on a request (GSR-T059).
//!
//! Each connection is served on its own thread, so the clock for the request
//! being served is a per-thread value: started when the broker holds the
//! request head, marked when the broker is ready to reach the destination,
//! and read once when the connection's outcome is recorded. It measures the
//! broker's own work (sign-in, the lent-value scan, the route decision, the
//! opening audit record and, on a terminated route, the cryptography of the
//! handshake with the box). Time spent waiting for the box to send bytes
//! ([`waiting`]), connecting to the destination and carrying bytes are the
//! network's or the client's time, not the broker's, and are not counted.
//!
//! Measurement only: nothing here is read by a decision. A clock holds
//! instants and a duration, never a host, path, name or payload.

use std::cell::Cell;
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
struct Clock {
    started: Instant,
    ready: Option<Instant>,
    /// Time spent waiting on the box before the broker was ready.
    waited: Duration,
}

thread_local! {
    static CLOCK: Cell<Option<Clock>> = const { Cell::new(None) };
}

/// Start timing the request this thread is about to serve, dropping any
/// clock a previous request left.
pub(crate) fn start() {
    CLOCK.with(|clock| {
        clock.set(Some(Clock {
            started: Instant::now(),
            ready: None,
            waited: Duration::ZERO,
        }));
    });
}

/// The broker is ready to reach the destination. Only the first call counts.
pub(crate) fn ready() {
    CLOCK.with(|clock| {
        if let Some(mut running) = clock.get() {
            if running.ready.is_none() {
                running.ready = Some(Instant::now());
                clock.set(Some(running));
            }
        }
    });
}

/// Run `wait`, a read of bytes the box has yet to send or a question put to
/// the container engine, and keep its time
/// out of the broker's own. Free when no clock runs or the broker is already
/// ready.
pub(crate) fn waiting<T>(wait: impl FnOnce() -> T) -> T {
    let counting = CLOCK.with(|clock| clock.get().is_some_and(|running| running.ready.is_none()));
    if !counting {
        return wait();
    }
    let began = Instant::now();
    let result = wait();
    let spent = began.elapsed();
    CLOCK.with(|clock| {
        if let Some(mut running) = clock.get() {
            if running.ready.is_none() {
                running.waited += spent;
                clock.set(Some(running));
            }
        }
    });
    result
}

/// Stop the clock and say how many microseconds the broker spent. A request
/// that reached its destination is timed up to the moment it was ready to; one
/// that was refused is timed to its refusal. Any other outcome, which has no
/// moment the broker was ready by, is not timed.
pub(crate) fn finish(refused: bool) -> Option<u64> {
    let running = CLOCK.with(Cell::take)?;
    let end = match running.ready {
        Some(ready) => ready,
        None if refused => Instant::now(),
        None => return None,
    };
    let own = end
        .saturating_duration_since(running.started)
        .saturating_sub(running.waited);
    Some(u64::try_from(own.as_micros()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_that_reached_its_destination_is_timed_to_the_ready_mark() {
        start();
        std::thread::sleep(Duration::from_millis(2));
        ready();
        std::thread::sleep(Duration::from_millis(300));
        let micros = finish(false).expect("timed");
        assert!((2_000..300_000).contains(&micros), "{micros}");
    }

    #[test]
    fn only_the_first_ready_mark_counts() {
        start();
        ready();
        std::thread::sleep(Duration::from_millis(300));
        ready();
        assert!(finish(false).expect("timed") < 300_000);
    }

    #[test]
    fn a_refusal_is_timed_to_its_end_and_any_other_unmarked_outcome_is_not_timed() {
        start();
        assert!(finish(true).is_some());
        start();
        assert_eq!(finish(false), None);
    }

    #[test]
    fn a_finished_clock_is_gone_and_an_unstarted_thread_has_none() {
        start();
        let _ = finish(true);
        assert_eq!(finish(true), None);
        ready();
        assert_eq!(finish(false), None);
        assert_eq!(waiting(|| 7), 7);
    }

    #[test]
    fn time_spent_waiting_for_the_box_is_left_out() {
        start();
        waiting(|| std::thread::sleep(Duration::from_millis(200)));
        ready();
        let micros = finish(false).expect("timed");
        assert!(micros < 150_000, "{micros}");
        start();
        waiting(|| std::thread::sleep(Duration::from_millis(200)));
        let refused = finish(true).expect("timed");
        assert!(refused < 150_000, "{refused}");
    }

    #[test]
    fn a_wait_after_the_ready_mark_changes_nothing() {
        start();
        ready();
        let result = waiting(|| 3);
        assert_eq!(result, 3);
        assert!(finish(false).is_some());
    }
}
