//! What this host offers the sandbox, and why when it offers none.

/// What this host offers the sandbox.
pub(crate) struct Host {
    pub(crate) box_available: bool,
    /// Where there is no box, the cause Guard found.
    pub(crate) outage: Option<Outage>,
}

/// Why the box does not start here: a stable code, and a sentence that says
/// what is missing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Outage {
    pub(crate) code: &'static str,
    pub(crate) sentence: &'static str,
}

impl Host {
    pub(super) fn here() -> Self {
        let box_available = guard_command::pretool::workspace_sandbox_available();
        Self {
            box_available,
            outage: if box_available { None } else { outage() },
        }
    }
}

#[cfg(target_os = "linux")]
fn outage() -> Option<Outage> {
    guard_command::restricted_pytest::box_outage().map(|cause| Outage {
        code: cause.code(),
        sentence: cause.sentence(),
    })
}

#[cfg(not(target_os = "linux"))]
fn outage() -> Option<Outage> {
    None
}
