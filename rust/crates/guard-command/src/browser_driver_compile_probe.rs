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
//! - a discriminated tool's probe names one of its cases through the discriminator.
//!
//! The profile cannot say what the probe reads. The relay reads its answer the way it reads any
//! driver report, and a probe that reports no single page leaves the page unknown.

use std::collections::BTreeMap;

use super::raw::RawPageProbe;
use super::text;
use super::{BrowserDriverCompileError, BrowserDriverOrigin, CompiledBrowserToolV1};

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
    match tools.get(&raw.tool) {
        Some(CompiledBrowserToolV1::Fixed(_)) => {}
        Some(CompiledBrowserToolV1::Discriminated {
            discriminator,
            cases,
        }) => {
            let named = arguments
                .get(discriminator)
                .is_some_and(|case| cases.contains_key(case));
            if !named {
                return Err(E::PageProbeInvalid);
            }
        }
        Some(CompiledBrowserToolV1::CdpPassthrough { .. }) | None => {
            return Err(E::PageProbeInvalid)
        }
    }
    Ok(Some(CompiledBrowserPageProbeV1 {
        tool: raw.tool,
        arguments,
    }))
}

#[cfg(test)]
#[path = "browser_driver_compile_probe_tests.rs"]
mod tests;
