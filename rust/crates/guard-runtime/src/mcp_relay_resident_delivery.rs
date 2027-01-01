//! Getting one request to the resident, and asking again only while it cannot have seen it.
//!
//! The request goes out after the resident proved who it is. On a busy machine that proof can take
//! longer than the time one try gives it, and then nothing was sent, so the relay tries again until
//! the call's time is up. Once the request may have arrived, that resident is never asked again.

use super::*;
use crate::resident_client::ResidentClientError;

/// The rest between two tries.
const PAUSE: Duration = Duration::from_millis(25);

/// Why one send brought no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Miss {
    /// The resident cannot have seen the request.
    Unsent,
    /// It may have seen it, and may have acted on it.
    MaybeSeen,
}

impl Miss {
    pub(super) fn of(error: &ResidentClientError) -> Self {
        if error.request_may_have_arrived {
            Self::MaybeSeen
        } else {
            Self::Unsent
        }
    }
}

impl ResidentRelayAuthority {
    pub(super) fn exchange_until(
        &mut self,
        guard_home: &Path,
        payload: &[u8],
        deadline: Instant,
    ) -> Option<Vec<u8>> {
        let state_base = guard_home.join(STATE_DIRECTORY);
        let find = || discover(&state_base);
        // The resident this round went to is kept whether or not it answered: a caller reading the
        // lane's runtime records the round against it. One that is gone fails the same way on the
        // next call, which looks for another from there.
        let (resident, output) = delivered(self.resident.take(), payload, deadline, find);
        self.resident = resident;
        output
    }
}

/// Sends `payload` to the `kept` resident, or to the one `find` names, and returns who was asked
/// last with its answer.
fn delivered(
    mut kept: Option<Resident>,
    payload: &[u8],
    deadline: Instant,
    mut find: impl FnMut() -> Option<Resident>,
) -> (Option<Resident>, Option<Vec<u8>>) {
    let mut seen: Option<ResidentState> = None;
    loop {
        let was_kept = kept.is_some();
        let Some(resident) = kept.take().or_else(&mut find) else {
            return (None, None);
        };
        // Only a restarted resident gets a request another one may have seen.
        if seen.as_ref().is_some_and(|state| same(state, &resident)) {
            return (Some(resident), None);
        }
        match send(&resident, payload, deadline) {
            Ok(output) => return (Some(resident), Some(output)),
            Err(Miss::MaybeSeen) if was_kept => seen = Some(resident.state),
            Err(Miss::Unsent) if remaining(deadline) >= PAUSE + MINIMUM_TIMEOUT => {
                std::thread::sleep(PAUSE);
            }
            Err(_) => return (Some(resident), None),
        }
    }
}

fn same(state: &ResidentState, resident: &Resident) -> bool {
    state.process_id == resident.state.process_id
        && state.process_start_marker == resident.state.process_start_marker
}

#[cfg(test)]
#[path = "mcp_relay_resident_delivery_tests.rs"]
mod tests;
