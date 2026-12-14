//! BP-T062: the page probe a driver profile declares.
//!
//! A call that names no URL acts on the page the browser shows. Before a site grant covers such a
//! call, the relay can ask the driver which page that is, with one call the profile declares. The
//! probe runs without the agent asking for it, so only a maintainer-reviewed profile may declare
//! one:
//!
//! - only a first-party profile may carry `pageProbe`; a contributed profile that does is refused;
//! - the probe names a tool the profile maps with a fixed verb or a discriminator, never a DevTools
//!   protocol passthrough;
//! - its arguments are a short, literal list of string values, so the call is the same every time;
//! - a discriminated tool's probe names one of its cases through the discriminator;
//! - the operation the probe resolves to (the fixed operation, or the named case) carries a verb
//!   that reports pages: `Read`, `Navigate` or `TabControl`. A click, typing, upload, script,
//!   cookie or storage verb is refused;
//! - no probe argument is one of that operation's URL, script, file, text or element pointers, so
//!   the probe can never name a page to open, a script to run, a file to send or text to type.
//!
//! A `Navigate` or `TabControl` tool given no URL argument cannot move the browser to a new page.
//! What a literal case value such as `list` does inside the driver is not visible to the compiler;
//! that part rests on the maintainer review every first-party profile gets.
//!
//! The profile cannot say what the probe reads. The relay reads its answer the way it reads any
//! driver report, and a probe that reports no single page leaves the page unknown.

use std::collections::BTreeMap;

use guard_contracts::BrowserVerbV1;

use super::raw::RawPageProbe;
use super::text;
use super::{
    BrowserDriverCompileError, BrowserDriverOrigin, CompiledBrowserOperationV1,
    CompiledBrowserToolV1,
};

/// The most arguments a probe may pass.
const MAX_PROBE_ARGUMENTS: usize = 4;

/// The read-only call that reports the page the browser shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledBrowserPageProbeV1 {
    /// A tool the profile maps.
    pub tool: String,
    /// The literal arguments of every probe call.
    pub arguments: BTreeMap<String, String>,
}

/// Compile a declared probe against the profile's compiled tools.
pub(super) fn compile_page_probe(
    raw: Option<RawPageProbe>,
    origin: BrowserDriverOrigin,
    tools: &BTreeMap<String, CompiledBrowserToolV1>,
) -> Result<Option<CompiledBrowserPageProbeV1>, BrowserDriverCompileError> {
    use BrowserDriverCompileError as E;
    let Some(raw) = raw else {
        return Ok(None);
    };
    if origin != BrowserDriverOrigin::FirstParty {
        return Err(E::PageProbeFirstPartyOnly);
    }
    if raw.arguments.len() > MAX_PROBE_ARGUMENTS {
        return Err(E::PageProbeInvalid);
    }
    let mut arguments = BTreeMap::new();
    for (key, value) in raw.arguments.into_entries() {
        if !text::is_pointer(&key) || !text::is_slug(&value) {
            return Err(E::PageProbeInvalid);
        }
        arguments.insert(key, value);
    }
    let operation = match tools.get(&raw.tool) {
        Some(CompiledBrowserToolV1::Fixed(operation)) => operation,
        Some(CompiledBrowserToolV1::Discriminated {
            discriminator,
            cases,
        }) => arguments
            .get(discriminator)
            .and_then(|case| cases.get(case))
            .ok_or(E::PageProbeInvalid)?,
        Some(CompiledBrowserToolV1::CdpPassthrough { .. }) | None => {
            return Err(E::PageProbeInvalid)
        }
    };
    if !reports_pages(operation) || names_a_pointer(operation, &arguments) {
        return Err(E::PageProbeInvalid);
    }
    Ok(Some(CompiledBrowserPageProbeV1 {
        tool: raw.tool,
        arguments,
    }))
}

/// Only verbs that can report the page the browser shows may probe.
fn reports_pages(operation: &CompiledBrowserOperationV1) -> bool {
    matches!(
        operation.verb,
        BrowserVerbV1::Read | BrowserVerbV1::Navigate | BrowserVerbV1::TabControl
    )
}

/// Whether a probe argument is a pointer through which the call could name a page, script, file,
/// text or element.
fn names_a_pointer(
    operation: &CompiledBrowserOperationV1,
    arguments: &BTreeMap<String, String>,
) -> bool {
    let pointers = &operation.pointers;
    [
        &pointers.url,
        &pointers.script,
        &pointers.file,
        &pointers.text,
        &pointers.element_name,
    ]
    .into_iter()
    .flatten()
    .any(|pointer| arguments.contains_key(pointer))
}

#[cfg(test)]
#[path = "browser_driver_compile_probe_tests.rs"]
mod tests;
