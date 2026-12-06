//! Steps that may share a line with a headless page dump: `mkdir -p docs &&
//! chromium --headless --dump-dom file://$PWD/public/index.html`.

use crate::{CanonicalCommandV1, CommandSegmentV1};

/// A chain of plain directory makes, headless browser steps and the plain
/// peers a print-only chain may hold (`| awk` on the dump, `&& printf` of the
/// titles it read). Each step is still proven on its own: the dump by its
/// page and profile checks, which accept a peer `mkdir` only when it is a
/// [`plain_directory_make`] and any other peer only when it creates nothing,
/// each `mkdir` by the workspace write proof, and `awk` or `sed` by their own
/// print-only or inert-edit proofs.
///
/// A browser named by its path (`~/.local/bin/chromium`) is a peer by its
/// basename; the segment proof still admits that spelling only for an
/// installed program's own launcher.
pub(super) fn dump_beside_directory_makes(model: &CanonicalCommandV1) -> bool {
    let browsers: Vec<&str> = model
        .segments
        .iter()
        .filter_map(|segment| segment.executable.as_deref())
        .filter(|executable| browser(executable))
        .collect();
    let mut peers = vec!["mkdir"];
    peers.extend(browsers.iter().copied());
    peers.extend(super::chain_temporary::EDIT_PEERS);
    model.segments.len() > 1
        && !browsers.is_empty()
        && super::chain_temporary::plain_chain(model, &peers)
        && model.segments.iter().all(|segment| {
            segment.executable.as_deref() != Some("mkdir") || plain_directory_make(segment)
        })
}

fn browser(executable: &str) -> bool {
    let basename = executable.rsplit(['/', '\\']).next().unwrap_or(executable);
    super::headless_browser_reads::BROWSERS.contains(&basename)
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
