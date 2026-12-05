//! Steps that may share a line with a headless page dump: `mkdir -p docs &&
//! chromium --headless --dump-dom file://$PWD/public/index.html`.

use crate::{CanonicalCommandV1, CommandSegmentV1};

/// A chain of plain directory makes and headless browser steps. Each step is
/// still proven on its own: the dump by its page and profile checks, which
/// accept a peer `mkdir` only when it is a [`plain_directory_make`], and each
/// `mkdir` by the workspace write proof.
pub(super) fn dump_beside_directory_makes(model: &CanonicalCommandV1) -> bool {
    let mut peers = vec!["mkdir"];
    peers.extend_from_slice(super::headless_browser_reads::BROWSERS);
    model.segments.len() > 1
        && super::chain_temporary::plain_chain(model, &peers)
        && model.segments.iter().all(|segment| {
            segment.executable.as_deref() != Some("mkdir") || plain_directory_make(segment)
        })
        && model.segments.iter().any(|segment| {
            segment
                .executable
                .as_deref()
                .is_some_and(|name| super::headless_browser_reads::BROWSERS.contains(&name))
        })
}

/// A `mkdir` of plain relative directories, `mkdir -p docs`. It makes only
/// directories, so it cannot create or link the page file a dump beside it
/// reads; a page path that names a directory is not a readable page.
pub(super) fn plain_directory_make(segment: &CommandSegmentV1) -> bool {
    let operands: Vec<&String> = segment
        .arguments
        .iter()
        .filter(|argument| argument.as_str() != "-p")
        .collect();
    segment
        .executable
        .as_deref()
        .and_then(|path| path.rsplit('/').next())
        == Some("mkdir")
        && segment.wrapper_chain.is_empty()
        && !segment.path_overridden
        && super::headless_browser_reads::quiet_redirects_only(&segment.text)
        && !operands.is_empty()
        && operands.iter().all(|operand| {
            !operand.is_empty()
                && !operand.starts_with(['-', '/', '~'])
                && operand
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))
                && operand.split('/').all(|part| part != "..")
        })
}
