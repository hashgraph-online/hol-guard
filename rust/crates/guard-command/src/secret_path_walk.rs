//! The secret path check for a walk that visits every file of a folder.
//!
//! [`is_request_secret_path`] reads a whole path each time it is asked. A walk
//! asks about hundreds of thousands of files whose folders it has already
//! cleared, so only the last name can still make a path secret. This answers
//! from that name when it can, and asks the full check for every other name.

use std::collections::HashSet;
use std::path::Path;
use std::sync::OnceLock;

use crate::secret_path_probe::is_request_secret_path;
use crate::shell_secret_read_support::{
    redacted_basename_labels, sensitive_basename_keywords, sensitive_basename_labels,
    sensitive_directory_labels, sensitive_directory_sequences, sensitive_extension_labels,
    sensitive_suffix_labels,
};

/// The check for the entries of one walk below `root`.
pub struct SecretPathWalk<'a> {
    root: &'a Path,
    /// The root itself names no secret location, so a folder below it is only
    /// secret through a name the walk has seen.
    cleared: bool,
}

impl<'a> SecretPathWalk<'a> {
    #[must_use]
    pub fn new(root: &'a Path) -> Self {
        let cleared = root.is_absolute()
            && root
                .to_str()
                .is_some_and(|text| !is_request_secret_path(text, Some(root), Some(root)));
        Self { root, cleared }
    }

    /// The answer of `is_request_secret_path` for `path`, whose last name is
    /// `name`. The walk never enters a folder this said is secret, which is
    /// what lets the last name decide.
    #[must_use]
    pub fn is_secret(&self, path: &str, name: &str) -> bool {
        !(self.cleared && is_ordinary(name))
            && is_request_secret_path(path, Some(self.root), Some(self.root))
    }
}

/// Whether `name` cannot complete any rule of the secret tables. Only a name of
/// plain characters is answered here: one that is hidden, ends in a dot or
/// holds a space, a quote, a colon or a backslash may be read another way.
pub(crate) fn is_ordinary(name: &str) -> bool {
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"._-+@=,".contains(&byte);
    if name.is_empty() || name.starts_with('.') || name.ends_with('.') || !name.bytes().all(plain) {
        return false;
    }
    let lowered;
    let name = if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
        lowered = name.to_ascii_lowercase();
        lowered.as_str()
    } else {
        name
    };
    !last_names().contains(name)
        && !sensitive_basename_keywords()
            .iter()
            .any(|keyword| name.contains(keyword))
        && !sensitive_extension_labels()
            .iter()
            .any(|(extension, _)| name.ends_with(extension))
}

/// Every name that completes a rule: the last part of each table entry.
fn last_names() -> &'static HashSet<&'static str> {
    static NAMES: OnceLock<HashSet<&'static str>> = OnceLock::new();
    NAMES.get_or_init(|| {
        let suffixes = sensitive_suffix_labels().keys().copied();
        let sequences = sensitive_directory_sequences()
            .iter()
            .map(|(names, _)| *names);
        sensitive_basename_labels()
            .keys()
            .chain(redacted_basename_labels().keys())
            .chain(sensitive_directory_labels().keys())
            .copied()
            .chain(
                suffixes
                    .chain(sequences)
                    .filter_map(|names| names.last().copied()),
            )
            .collect()
    })
}

#[cfg(test)]
#[path = "secret_path_walk_tests.rs"]
mod tests;
