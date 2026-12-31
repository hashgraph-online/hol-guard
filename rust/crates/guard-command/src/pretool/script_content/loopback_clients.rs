//! Programs that only connect to a port of this machine.
//!
//! A smoke test, as `node -e "fetch('http://127.0.0.1:3000/')" && npm test`,
//! needs no port to serve on. The macOS box then opens its port for outgoing
//! connections alone, so nothing beside it can answer other machines there
//! and the rest of the command does not have to be read for servers.

use std::sync::LazyLock;

use regex::Regex;

use super::super::executable_basename;
use super::local_servers::runs_nothing_else;
use super::loopback::kept_on_this_machine;
use super::PathContext;

/// How a program uses the ports it earns.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Use {
    /// It may serve on them, and nothing in the command leaves this machine.
    Serves,
    /// It may only connect to them.
    Connects,
}

/// A program that names one of these may need to serve. One that serves in a
/// way not named here still could not: the box refuses it the port.
static MAY_SERVE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:listen|createServer|createSecureServer|Server|serve|child_process)\b")
        .unwrap()
});
/// The scripts of a project that check or build it. Any other may start the
/// server the program connects to, which would need the port as well.
static CHECKS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:t|test|tests|lint|check|typecheck|type-check|build)(?::[\w:.-]+)?$").unwrap()
});

/// How the program at `launch`, made of `sources`, may use the ports it names,
/// or `None` when it may not use them at all.
pub(super) fn port_use(
    segments: &[crate::CommandSegmentV1],
    launch: usize,
    sources: &[String],
    context: PathContext<'_>,
) -> Option<Use> {
    if kept_on_this_machine(segments, launch, sources, context) {
        return Some(Use::Serves);
    }
    only_connects(segments, launch, sources).then_some(Use::Connects)
}

/// Whether the program at `launch` serves nothing itself and no other step
/// needs its port to.
fn only_connects(segments: &[crate::CommandSegmentV1], launch: usize, sources: &[String]) -> bool {
    !sources.iter().any(|source| MAY_SERVE.is_match(source))
        && segments
            .iter()
            .enumerate()
            .filter(|(other, _)| *other != launch)
            .all(|(_, segment)| runs_nothing_else(segment) || checks_the_project(segment))
}

fn checks_the_project(segment: &crate::CommandSegmentV1) -> bool {
    let runner = executable_basename(segment.executable.as_deref().unwrap_or_default());
    if !matches!(runner, "npm" | "pnpm" | "yarn" | "bun") {
        return false;
    }
    let mut words = segment
        .arguments
        .iter()
        .map(String::as_str)
        .filter(|word| !word.starts_with('-'))
        .peekable();
    words.next_if(|word| matches!(*word, "run" | "run-script"));
    words.next().is_some_and(|script| CHECKS.is_match(script))
}

#[cfg(test)]
#[path = "loopback_clients_tests.rs"]
mod tests;
