//! Changing one word of one server entry the person wrote, for
//! `browser_driver_connect`: the driver package that floats becomes the same
//! package at an exact version.
//!
//! The entry keeps its other arguments, its environment and its comments,
//! because only the package word is replaced in the text. The result is read
//! back and must differ from the old settings by that one argument; otherwise
//! nothing is offered.

use serde_json::Value;

use super::{document, servers, tool};

/// How many places in the text are tried before giving up. Settings files
/// also hold history, which can repeat the package name.
const MAX_PLACES: usize = 32;

/// The settings text with `from` replaced by `to` in the arguments of the
/// entry named `name`. `None` when the entry does not hold `from` in exactly
/// one argument, or when the text cannot be changed there alone.
pub(crate) fn plan_server_word(
    ai_tool: &str,
    before: &str,
    name: &str,
    from: &str,
    to: &str,
) -> Option<String> {
    let tool = tool(ai_tool)?;
    let old = document(tool, before).ok()?;
    let present = servers(tool, &old).ok()?;
    let args = present.get(name)?.get("args")?.as_array()?;
    let mut holding = args.iter().enumerate().filter_map(|(at, arg)| {
        let option = arg.as_str()?.strip_suffix(from)?;
        matches!(option, "" | "--package=").then(|| (at, format!("{option}{to}")))
    });
    let (at, wanted) = holding.next()?;
    if holding.next().is_some() {
        return None;
    }
    let mut expected = old;
    *expected
        .get_mut(tool.table)?
        .get_mut(name)?
        .get_mut("args")?
        .get_mut(at)? = Value::String(wanted);
    before
        .match_indices(from)
        .map(|(start, _)| (start, start + from.len()))
        .filter(|(_, end)| before[*end..].starts_with(['"', '\'']))
        .take(MAX_PLACES)
        .map(|(start, end)| format!("{}{to}{}", &before[..start], &before[end..]))
        .find(|after| document(tool, after).is_ok_and(|new| new == expected))
}

#[cfg(test)]
#[path = "cloud_actions_host_config_word_tests.rs"]
mod tests;
