//! Programs that only connect to a port of this machine.
//!
//! A smoke test, as `node -e "fetch('http://127.0.0.1:3000/')" && npm test`,
//! needs no port to serve on. The macOS box then opens its port for outgoing
//! connections alone, so nothing beside it can answer other machines there
//! and the rest of the command does not have to be read for servers.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;

use super::super::executable_basename;
use super::local_servers::{runs_nothing_else, started_ports};
use super::loopback::{kept_on_this_machine, mask_strings, may_rewrite, program_ports};
use super::{code_lines, Language, PathContext, NODE_NETWORK};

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
    Regex::new(r"\b(?:listen|createServer|createSecureServer|Server|serve)\b").unwrap()
});
/// Looked for in strings as well, where a program names its modules.
static STARTS_OTHERS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bchild_process\b").unwrap());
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
    !sources.iter().any(|source| may_serve(source))
        && segments
            .iter()
            .enumerate()
            .filter(|(other, _)| *other != launch)
            .all(|(_, segment)| runs_nothing_else(segment) || checks_the_project(segment))
}

/// A word of a comment or of a string, as in `fetch(".../api/listen")`, serves
/// nothing.
fn may_serve(source: &str) -> bool {
    let code = code_lines(Language::Node, source);
    STARTS_OTHERS.is_match(&code) || MAY_SERVE.is_match(&mask_strings(&code).unwrap_or(code))
}

/// Whether the script file at `launch` runs as it was read. A check of the
/// project that comes after it may write files, but the script has run by
/// then, and the check may connect to the same ports in any case.
pub(super) fn runs_as_read(
    segments: &[crate::CommandSegmentV1],
    launch: usize,
    sources: &[String],
) -> bool {
    let others: Vec<_> = segments
        .iter()
        .enumerate()
        .filter(|(other, segment)| {
            *other <= launch || segment.text.contains('>') || !checks_the_project(segment)
        })
        .map(|(_, segment)| segment.clone())
        .collect();
    !may_rewrite(&others, launch)
        && (others.len() == segments.len() || only_connects(segments, launch, sources))
}

/// How the program at `launch` may use its ports and those of the scripts it
/// starts: `None` when neither needs any, and otherwise the ports it earns, if
/// any.
pub(super) fn earned(
    segments: &[crate::CommandSegmentV1],
    launch: usize,
    sources: &[String],
    context: PathContext<'_>,
) -> Option<Option<(Use, BTreeSet<u16>)>> {
    let own = sources
        .iter()
        .any(|source| NODE_NETWORK.is_match(&code_lines(Language::Node, source)));
    let started = started_ports(sources, context);
    if !own && started.is_empty() {
        return None;
    }
    let used = port_use(segments, launch, sources, context);
    if !own && used.is_none() {
        return None;
    }
    Some(used.and_then(|used| {
        let mut ports = if own {
            program_ports(sources, context.home_dir)?
        } else {
            BTreeSet::new()
        };
        ports.extend(started);
        Some((used, ports))
    }))
}

/// Whether `option` of the package tool `runner` takes the next word as its
/// value, or `None` for one that is not known.
fn takes_value(runner: &str, option: &str) -> Option<bool> {
    match (runner, option) {
        ("npm", "--workspace" | "-w" | "--prefix" | "-C")
        | ("pnpm", "--dir" | "-C" | "--filter" | "-F")
        | ("yarn", "--cwd")
        | ("bun", "--cwd" | "--filter" | "-F") => Some(true),
        (_, "--silent" | "--if-present")
        | ("npm" | "pnpm" | "yarn", "-s")
        | ("npm", "--quiet" | "--workspaces" | "-ws")
        | ("pnpm", "--recursive" | "-r" | "--workspace-root" | "-w") => Some(false),
        _ => (option.starts_with("--") && option.contains('=')).then_some(false),
    }
}

/// The script of the project that `runner` runs, or `None` when it is not
/// clear which word names it.
fn project_script<'a>(runner: &str, arguments: &'a [String]) -> Option<&'a str> {
    let mut words = arguments.iter().map(String::as_str);
    let mut run = false;
    while let Some(word) = words.next() {
        if word.starts_with('-') {
            if takes_value(runner, word)? {
                words.next()?;
            }
        } else if !run && matches!(word, "run" | "run-script") {
            run = true;
        } else {
            return Some(word);
        }
    }
    None
}

fn checks_the_project(segment: &crate::CommandSegmentV1) -> bool {
    let runner = executable_basename(segment.executable.as_deref().unwrap_or_default());
    matches!(runner, "npm" | "pnpm" | "yarn" | "bun")
        && project_script(runner, &segment.arguments).is_some_and(|script| CHECKS.is_match(script))
}

#[cfg(test)]
#[path = "loopback_clients_tests.rs"]
mod tests;
