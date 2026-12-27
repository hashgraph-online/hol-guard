//! The broker's package holds on the package `PATH` shim route (GSB-T183).
//!
//! With the egress broker in force for a harness and package verdicts on,
//! the hook route sends that harness's `npx`, `bunx` and `bun x` registry
//! fetches into the workspace sandbox, where the broker passes a pinned or
//! cleared package and holds or refuses anything else. A process that runs
//! on the host, such as a run the person approved, reaches the same runner
//! through Guard's package shim instead, and the shim used to answer it from
//! its own rules alone. Here the shim takes the broker's decision for the
//! name and version before the fetch: a refused package is blocked, and a
//! package the broker would hold, or a fetch it cannot judge, is sent for
//! review. The decision only ever
//! raises an allow; a review or block from the shim's own rules stands.
//!
//! The harness is the one the shim verified by its signed executable, or else
//! the nearest parent process named like one. That name is not proof: a script
//! or an editor terminal can carry it, and then a fetch the person typed is
//! reviewed too. This is safe because the decision can only raise an allow.

use crate::guard_store_egress_package_feed::packages;
use guard_command::pretool::package_broker::{shim_registry_fetch, ShimFetch};
use guard_contracts::{ProtectRequestRequestV1, ProtectVerdictV1};
use guard_egress_broker::registry_verdict::{Artifact, Blocked, Decision, Ecosystem};
use std::path::{Path, PathBuf};
use time::OffsetDateTime;

/// The registry `npx`, `bunx` and `bun x` fetch from when no settings file
/// names another. Where one exists the fetch is [`ShimFetch::Unjudged`].
const NPM_REGISTRY: &str = "registry.npmjs.org";
/// The risk signal a held fetch carries into the review.
pub(crate) const HELD_SIGNAL: &str = "broker_package_held";
const HELD_REASON: &str = "This runner fetches a package the egress broker would hold: \
no lockfile pin or cleared verdict covers this name and version.";
const UNJUDGED_REASON: &str = "This runner fetches something the egress broker cannot judge: \
a registry settings file, a source or an option decides what it downloads.";
/// The launcher files its approval request for `bunx`, not for `bun x`, so a
/// held `bun x` names the spelling a person can approve.
const APPROVABLE_SPELLING: &str = " Run it as `bunx` instead: Guard can ask for approval of that \
spelling.";
const BLOCKED_REASON: &str =
    "This runner fetches a package the egress broker refuses: a bad verdict or advisory names it.";

/// Raise `verdict` to the broker's decision for the package the shim's
/// runner fetches, when the broker judges that harness's fetches.
pub(crate) fn apply(request: &ProtectRequestRequestV1, verdict: &mut ProtectVerdictV1) {
    apply_in(request, verdict, std::env::var("HOME").ok().as_deref());
}

/// Whether the broker is in force for `harness` with package verdicts on.
/// Unlike the hook route, a lent credential does not matter here: this step
/// only raises an allow to the broker's hold or block and never drops a
/// review, so a credential lent for another family or host leaves it on.
fn broker_judges_shim_fetches(guard_home: &Path, harness: &str) -> bool {
    guard_egress_broker::gate::read(guard_home)
        .is_some_and(|gate| gate.package_verdicts && gate.for_harness(harness).is_some())
}

/// [`apply`] with the person's home folder, where their own registry
/// settings files live.
fn apply_in(request: &ProtectRequestRequestV1, verdict: &mut ProtectVerdictV1, home: Option<&str>) {
    if verdict.action != "allow" {
        return;
    }
    let (Some(harness), Some(cwd), Some(guard_home)) = (
        request.harness.as_deref(),
        request.cwd.as_deref().map(Path::new),
        guard_home(request),
    ) else {
        return;
    };
    if !broker_judges_shim_fetches(&guard_home, harness) {
        return;
    }
    let spec = match shim_registry_fetch(&request.command, cwd, home) {
        None => return,
        Some(ShimFetch::Unjudged) => {
            hold(verdict, UNJUDGED_REASON);
            name_approvable_spelling(request, verdict);
            return;
        }
        Some(ShimFetch::Registry(spec)) => spec,
    };
    let decision = match exact_artifact(&spec) {
        Some(artifact) => packages(&guard_home, cwd).decide_unfetched(
            NPM_REGISTRY,
            &artifact,
            OffsetDateTime::now_utc(),
        ),
        // A range or no version names no artifact the broker could clear.
        None => Decision::Held(guard_egress_broker::registry_verdict::HoldReason::Unknown),
    };
    raise(verdict, &decision);
    name_approvable_spelling(request, verdict);
}

fn name_approvable_spelling(request: &ProtectRequestRequestV1, verdict: &mut ProtectVerdictV1) {
    let bun = request.command.first().is_some_and(|program| {
        Path::new(program)
            .file_stem()
            .is_some_and(|name| name.eq_ignore_ascii_case("bun"))
    });
    if bun && verdict.action == "review" {
        verdict.reason.push_str(APPROVABLE_SPELLING);
    }
}

fn raise(verdict: &mut ProtectVerdictV1, decision: &Decision) {
    match decision {
        Decision::Pass => {}
        Decision::Blocked(Blocked::Verdict | Blocked::PinMismatch) => {
            verdict.action = "block".to_owned();
            verdict.reason = BLOCKED_REASON.to_owned();
            push_signal(verdict);
        }
        Decision::Held(_) => {
            hold(verdict, HELD_REASON);
        }
    }
}

fn hold(verdict: &mut ProtectVerdictV1, reason: &str) {
    verdict.action = "review".to_owned();
    verdict.reason = reason.to_owned();
    push_signal(verdict);
}

fn push_signal(verdict: &mut ProtectVerdictV1) {
    if !verdict
        .risk_signals
        .iter()
        .any(|signal| signal == HELD_SIGNAL)
    {
        verdict.risk_signals.push(HELD_SIGNAL.to_owned());
    }
}

/// The Guard home: the request's own, or the directory of its store.
fn guard_home(request: &ProtectRequestRequestV1) -> Option<PathBuf> {
    if !request.guard_home.is_empty() {
        return Some(PathBuf::from(&request.guard_home));
    }
    let store = Path::new(request.store_path.as_deref()?);
    (store.file_name()? == "guard.db")
        .then(|| store.parent().map(Path::to_path_buf))
        .flatten()
}

/// The npm artifact `spec` names with an exact version: `name@1.2.3` or
/// `@scope/name@1.2.3-rc.1`.
fn exact_artifact(spec: &str) -> Option<Artifact> {
    let at = spec.get(1..)?.find('@')? + 1;
    let (name, version) = (&spec[..at], &spec[at + 1..]);
    let exact = version.split(['-', '+']).next().is_some_and(|core| {
        let parts: Vec<&str> = core.split('.').collect();
        parts.len() == 3
            && parts
                .iter()
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    }) && version
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'));
    exact.then(|| Artifact {
        ecosystem: Ecosystem::Npm,
        name: name.to_owned(),
        version: version.to_owned(),
    })
}

#[cfg(all(test, unix))]
#[path = "protect_broker_hold_tests.rs"]
mod tests;
