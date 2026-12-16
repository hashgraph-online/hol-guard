//! A script whose network use the egress broker mediates.
//!
//! A contained run is otherwise given no network, so a script that names a
//! network client keeps its review rather than fail in the sandbox
//! ([`super::keeps_network_review`]). When the user has turned the broker on
//! for this harness, the run's only route out is the broker: pinned hosts are
//! tunnelled, an unknown host gets a bounded read with no request body, and
//! every other destination is refused. Such a script can then run contained.
//!
//! The lift is narrow. Every program the command launches must have been read
//! whole, must name no credential store, must not reach past the workspace,
//! and its source must name no credential word or sensitive location other
//! than a read of its own environment. A script
//! that fails any of these keeps the review it has today. The broker gate is
//! read from the Guard home the hook reported; with no gate, a malformed one or
//! a gate that does not list this harness, nothing changes.
//!
//! The gate's format belongs to the broker, which this crate must not depend
//! on (it would join the catalog identity), so the runtime registers the
//! reader at launch. With nothing registered the broker counts as off.

use std::path::Path;
use std::sync::OnceLock;

use super::{assess, sent_model, Findings, PathContext};
use crate::CanonicalCommandV1;

/// Whether the egress broker serves `harness` under the Guard home at the
/// path: the runtime reads the broker's gate.
pub type NetworkBrokerProbe = fn(&Path, &str) -> bool;

static PROBE: OnceLock<NetworkBrokerProbe> = OnceLock::new();

/// Register the broker gate reader once per process. Later calls are ignored.
pub fn register_network_broker_probe(probe: NetworkBrokerProbe) {
    let _ = PROBE.set(probe);
}

/// Whether the egress broker carries this command's network use, so its
/// network review can give way to containment.
pub(in crate::pretool) fn carries_network(
    model: &CanonicalCommandV1,
    command_text: Option<&str>,
    harness: &str,
    context: PathContext<'_>,
) -> bool {
    if !broker_serves(harness, context) {
        return false;
    }
    let fits = |model: &CanonicalCommandV1| {
        let found = assess(model, context);
        // A program assessment skips, one whose source could not be read or
        // reached, leaves no finding: every launched program must have one.
        !found.is_empty()
            && found.len() == launched_programs(model, context)
            && found.iter().all(mediated)
    };
    fits(model) && sent_model(model, command_text).is_none_or(|sent| fits(&sent))
}

/// How many programs the command launches, counted on the same reading of
/// the command [`assess`] makes.
fn launched_programs(model: &CanonicalCommandV1, context: PathContext<'_>) -> usize {
    super::structure(model, context).map_or(0, |(_, segments)| {
        segments
            .iter()
            .filter(|segment| super::launch::launched_program(segment).is_some())
            .count()
    })
}

/// The broker is on for `harness` under the hook's Guard home. Windows boxes
/// have no broker route yet.
fn broker_serves(harness: &str, context: PathContext<'_>) -> bool {
    if cfg!(windows) {
        return false;
    }
    let Some(probe) = PROBE.get() else {
        return false;
    };
    context
        .guard_home
        .is_some_and(|home| probe(Path::new(home), harness))
}

/// One program whose only concern is its network use.
fn mediated(found: &Findings) -> bool {
    found.complete
        && !found.credential_store
        && !found.host_reach
        && !found.sources.is_empty()
        && !found.sources.iter().any(|source| sensitive_source(source))
}

/// Whether a program's source names a credential word or a sensitive
/// location. A read of the program's own environment is not one: the box
/// starts from an allowlisted environment, and the only workspace value it
/// adds is one the broker leases, which it refuses on every request and the
/// sink redacts from output (ADR 0030). A named credential variable such as
/// `os.environ["AWS_SECRET_ACCESS_KEY"]` still counts.
fn sensitive_source(source: &str) -> bool {
    crate::pretool::sensitive_command(source)
        && !crate::pretool::workspace_contained::environment_reads::only_environment_reads(Some(
            source,
        ))
}
