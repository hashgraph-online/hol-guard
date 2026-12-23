//! The gate changes behind `hol-guard sandbox on` and `off`.
//!
//! Each change reads a gate, edits it and writes it back, so the caller holds
//! [`hold`] across it: two switch commands for different harnesses cannot both
//! read the same broker gate and then replace one another's write. The caller
//! keeps the lock through the rung it notes afterwards and through a status
//! read and its note, so recorded rungs follow the order of the changes.
//! Contained entry has its own lock inside `contained_entry::update`; the order
//! is always this lock first, so the two never wait on each other.

use std::collections::BTreeSet;
use std::path::Path;

use guard_command::contained_entry;
use guard_egress_broker::{gate as broker, policy::Profile};

use super::{Host, Piece};
use crate::contained_entry_cli::every_spelling;

const LOCK_FILE: &str = ".sandbox-switch.lock";

/// Hold the switch lock until the returned file is dropped. The gate
/// functions below expect it to be held.
pub(super) fn hold(home: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(home.join(LOCK_FILE))?;
    fs2::FileExt::lock_exclusive(&file)?;
    Ok(file)
}

/// Check every piece, change the gates, and read each back. The first check
/// that fails is returned and nothing past it runs.
pub(super) fn turn_on(home: &Path, host: &Host, harness: &str) -> Result<(), Piece> {
    if !host.box_available {
        return Err(Piece::Box);
    }
    // Checks that change nothing come first.
    contained_entry::effective(home).ok_or(Piece::ContainedEntry)?;
    let current = existing_broker_gate(home)?;
    journal_opens(home).then_some(()).ok_or(Piece::Journal)?;
    let mut gate = match current {
        Some(gate) => gate,
        None => broker::Gate::new(BTreeSet::new(), Profile::default(), BTreeSet::new())
            .ok_or(Piece::Broker)?,
    };
    let spelled = every_spelling([harness]);
    gate.harnesses.extend(spelled.iter().cloned());
    broker::write(home, &gate).map_err(|_| Piece::Broker)?;
    if broker::enabled(home, harness).is_none() {
        return Err(Piece::Broker);
    }
    contained_entry::update(home, |current| {
        let mut next = current.clone();
        next.harnesses.extend(spelled.iter().cloned());
        next.declined.retain(|name| !spelled.contains(name));
        Some(next)
    })
    .map_err(|_| Piece::ContainedEntry)?;
    if !contained_entry::enabled(Some(home), harness) {
        return Err(Piece::ContainedEntry);
    }
    Ok(())
}

/// The broker gate, `None` when no file is there, and an error when a file
/// is there that `read` rejects, since writing over it would drop its
/// settings.
fn existing_broker_gate(home: &Path) -> Result<Option<broker::Gate>, Piece> {
    match std::fs::symlink_metadata(broker::gate_path(home)) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        _ => broker::read(home).map(Some).ok_or(Piece::Broker),
    }
}

/// Take `harness` out of both gates without recording a decline, so a refused
/// `on` leaves it at its default.
pub(super) fn withdraw(home: &Path, harness: &str) -> Result<(), Piece> {
    let spelled = every_spelling([harness]);
    let broker_result = match existing_broker_gate(home) {
        Ok(Some(mut gate)) => {
            let before = gate.harnesses.len();
            gate.harnesses.retain(|name| !spelled.contains(name));
            if gate.harnesses.len() != before {
                broker::write(home, &gate).map_err(|_| Piece::Broker)
            } else {
                Ok(())
            }
        }
        Ok(_) => Ok(()),
        Err(piece) => Err(piece),
    };
    let entry_result = contained_entry::update(home, |current| {
        let mut next = current.clone();
        next.harnesses.retain(|name| !spelled.contains(name));
        (next.harnesses.len() != current.harnesses.len()).then_some(next)
    })
    .map(|_| ())
    .map_err(|_| Piece::ContainedEntry);
    broker_result.and(entry_result)
}

/// Where a refused `on` left a harness, as read back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Left {
    /// Every piece is off.
    Off,
    /// The broker is off, and contained entry is on only because this harness
    /// has it on by default. A refused command is not a choice to turn that
    /// off, so it stands.
    Default,
    /// Something the command turned on, or found on, is still on.
    PieceOn,
}

impl Left {
    pub(super) fn read(home: &Path, harness: &str) -> Self {
        if broker::enabled(home, harness).is_some() {
            return Self::PieceOn;
        }
        if !contained_entry::enabled(Some(home), harness) {
            return Self::Off;
        }
        let chosen =
            contained_entry::effective(home).is_none_or(|gate| gate.harnesses.contains(harness));
        if chosen {
            Self::PieceOn
        } else {
            Self::Default
        }
    }
}

/// Contained entry off with a recorded decline, and the broker off, for each
/// harness. A Guard home that is not there is created to record the decline.
pub(super) fn turn_off(home: &Path, harnesses: &[String]) -> Result<(), Piece> {
    crate::contained_entry_cli::ensure_guard_home(home).map_err(|_| Piece::ContainedEntry)?;
    let named = every_spelling(harnesses.iter().map(String::as_str));
    if let Some(mut gate) = existing_broker_gate(home)? {
        let before = gate.harnesses.len();
        gate.harnesses.retain(|harness| !named.contains(harness));
        if gate.harnesses.len() != before {
            broker::write(home, &gate).map_err(|_| Piece::Broker)?;
        }
    }
    contained_entry::update(home, |current| {
        let mut next = current.clone();
        next.harnesses.retain(|harness| !named.contains(harness));
        next.declined.extend(named.iter().cloned());
        Some(next)
    })
    .map_err(|_| Piece::ContainedEntry)?;
    Ok(())
}

/// The undo journal opens and lists its sessions. It exists on Unix only, so
/// no other host passes; the box check refuses those hosts first anyway.
#[cfg(unix)]
fn journal_opens(home: &Path) -> bool {
    guard_undo_journal::store::Journal::open(home)
        .and_then(|journal| journal.sessions().map(|_| ()))
        .is_ok()
}

#[cfg(not(unix))]
fn journal_opens(_home: &Path) -> bool {
    false
}
