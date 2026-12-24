//! The operands of a command that name what its run is lent
//! ([`crate::contained_box_view::lends`]).
//!
//! The loan is for reading, so only two kinds of program get it: one that
//! only reads the files it is handed, and Python or Node running a script of
//! the workspace. A copy, a move or an editor names an outside path it may
//! write and keeps its review, as does a script told where to put its output.

use crate::CommandSegmentV1;
use std::path::{Path, PathBuf};

/// Programs that only read the files they are handed, in every form.
const READERS: [&str; 17] = [
    "cat",
    "cmp",
    "cut",
    "diff",
    "egrep",
    "fgrep",
    "grep",
    "head",
    "jq",
    "md5",
    "md5sum",
    "nl",
    "sha1sum",
    "sha256sum",
    "shasum",
    "tail",
    "wc",
];

/// Each lent operand of `segment`, as written and as the path it names.
pub(super) fn of(segment: &CommandSegmentV1) -> Vec<(String, PathBuf)> {
    let name = super::program_name(segment);
    let operands = if READERS.contains(&name.as_str()) {
        &segment.arguments[..]
    } else if name == "node" || name.starts_with("python") {
        after_the_script(&segment.arguments)
    } else {
        &[]
    };
    operands
        .iter()
        .map(|word| match word.split_once('=') {
            Some((option, value)) if option.starts_with('-') => value,
            _ => word.as_str(),
        })
        .filter(|word| word.starts_with('/') && crate::contained_box_view::lends(word))
        .map(|word| (word.to_owned(), PathBuf::from(word)))
        .collect()
}

/// What a script of the workspace is handed. Empty when the script is itself
/// outside it, when an option comes first, or when one names an output.
fn after_the_script(arguments: &[String]) -> &[String] {
    let Some((script, rest)) = arguments.split_first() else {
        return &[];
    };
    let writes = |word: &String| {
        let option = word.split('=').next().unwrap_or_default();
        option.starts_with("-o")
            || option.starts_with('-')
                && ["out", "dest", "write", "save", "target", "report"]
                    .iter()
                    .any(|name| option.to_ascii_lowercase().contains(name))
    };
    if script.starts_with(['-', '/', '~'])
        || Path::new(script).is_absolute()
        || rest.iter().any(writes)
    {
        return &[];
    }
    rest
}
