//! `export CARGO_INCREMENTAL=0`: an `export` of literal settings before the
//! programs the rest of the text starts.

use super::substitution;

/// One plain `export` of literal settings, each one a setting an environment
/// prefix may carry into a review ([`crate::pretool::shown_setting`]), or
/// a `NODE_OPTIONS` that only sizes the engine or changes what it prints.
///
/// The export puts each value in the environment of every program the rest of
/// the text starts, as the same setting in front of each of them would. That
/// prefix spelling already reaches review, while the leading builtin made the
/// whole text look as if it moved data: `export CARGO_INCREMENTAL=0; cargo
/// test -q > /tmp/b.log 2>&1` blocked with no approval left to give it. So an
/// exported name passes exactly the test a prefix name does: a plain
/// identifier (`PATH+=` is not one), and no name that steers lookup, loading,
/// a compiler, a package manager's configuration or a credential (`PATH`,
/// `LD_PRELOAD`, `CC`, `NODE_OPTIONS=--require=...`). A standalone scratch
/// name is not enough here: it is only safe because nothing exports it.
///
/// A value may start at `$PWD`, and `PYTHONPATH`, `NODE_PATH` or `JAVA_HOME`
/// may name folders below it, as `PYTHONPATH=$PWD/src` does
/// (see [`crate::pretool::shown_exported_setting`]). A value that expands
/// anything else or keeps a substitution's output (one such assignment alone
/// is `declares_substituted_output`'s question), a search path such as
/// `PYTHONPATH=src` that a later `cd` would move, an option such as
/// `export -f`, a bare name and a builtin spelled with quotes keep that
/// refusal.
pub(super) fn exports_literal_settings(piece: &str) -> bool {
    let mut words = piece
        .split_whitespace()
        .skip_while(|word| matches!(*word, "do" | "then" | "else" | "elif"));
    if words.next() != Some("export") {
        return false;
    }
    let mut settings = words.peekable();
    settings.peek().is_some()
        && settings.all(|word| {
            word.split_once('=').is_some_and(|(name, value)| {
                let value = value
                    .strip_prefix('"')
                    .and_then(|inner| inner.strip_suffix('"'))
                    .unwrap_or(value);
                !value.contains(['`', '~', '\\'])
                    && !value.contains(substitution::OUTPUT)
                    && (crate::pretool::shown_exported_setting(name, value)
                        || (name == "NODE_OPTIONS" && guard_contracts::node_options_inert(value)))
            })
        })
}
