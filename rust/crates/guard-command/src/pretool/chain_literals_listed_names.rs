//! Whether every name a listing can print reaches the reader as one path.

use super::Listing;
use std::cell::OnceCell;
use std::collections::HashSet;
use std::path::Path;
use std::time::Instant;

/// Entries one check may look at, as many as a plain search walk.
const MAX_ENTRIES: usize = 20_000;
const MAX_DEPTH: usize = 64;

pub(super) struct Names<'a> {
    /// The directory the listing runs in.
    pub(super) base: &'a Path,
    /// Whether the shell splits the value into words and matches patterns in
    /// them. Inside double quotes it does neither.
    pub(super) split: bool,
    /// Whether Git prints some names in its quoted spelling.
    pub(super) escaped: bool,
    /// The names in the index of the repository around `base`, read once for
    /// every listing of a command.
    pub(super) index: &'a OnceCell<Option<HashSet<Vec<u8>>>>,
}

impl Names<'_> {
    /// Whether each root and every entry below it has a name the shell passes
    /// on unchanged, with no link a listing would print.
    pub(super) fn plain(&self, listing: &Listing) -> bool {
        let stop = crate::pretool::search_scope_budget::submission_walk_stop();
        let mut left = MAX_ENTRIES;
        // A name only the index holds is printed too.
        if !listing.on_disk && !self.indexed(listing, stop) {
            return false;
        }
        listing.roots.iter().all(|root| {
            let (directory, pattern) = match root.rsplit_once('/') {
                Some((parent, last)) if listing.patterns && patterned(last) => (parent, true),
                None if listing.patterns && patterned(root) => (".", true),
                _ => (root.as_str(), false),
            };
            if directory.is_empty()
                || directory.starts_with(['-', '~'])
                || !directory.split('/').all(|part| self.passes(part))
            {
                return false;
            }
            // The words name what the listing walks; a root that is itself a
            // link is walked where it leads.
            let Ok(resolved) = std::fs::canonicalize(self.base.join(directory)) else {
                return false;
            };
            if resolved.is_file() {
                return !pattern
                    && std::fs::symlink_metadata(self.base.join(directory))
                        .is_ok_and(|entry| !entry.is_symlink());
            }
            self.below(&resolved, listing, stop, &mut left)
        })
    }

    /// Whether every name the repository's index holds below the roots is one
    /// the shell passes on unchanged.
    fn indexed(&self, listing: &Listing, stop: Option<Instant>) -> bool {
        let Ok(base) = std::fs::canonicalize(self.base) else {
            return false;
        };
        let Some(repository) = base
            .ancestors()
            .take(MAX_DEPTH)
            .find(|directory| std::fs::symlink_metadata(directory.join(".git")).is_ok())
        else {
            return false;
        };
        let expired = || stop.is_some_and(|stop| Instant::now() >= stop);
        if expired() {
            return false;
        }
        let read = || crate::pretool::search_scope_tracked::read_index(repository);
        let Some(names) = self.index.get_or_init(read) else {
            return false;
        };
        let mut roots = Vec::new();
        for root in &listing.roots {
            let Some(root) = std::fs::canonicalize(base.join(root))
                .ok()
                .and_then(|root| root.strip_prefix(repository).map(Path::to_path_buf).ok())
            else {
                return false;
            };
            roots.push(root);
        }
        names.iter().all(|name| {
            !expired()
                && std::str::from_utf8(name).is_ok_and(|name| {
                    !roots.iter().any(|root| Path::new(name).starts_with(root))
                        || name.split('/').all(|part| self.passes(part))
                })
        })
    }

    fn below(
        &self,
        root: &Path,
        listing: &Listing,
        stop: Option<Instant>,
        left: &mut usize,
    ) -> bool {
        // A `[slug]` the shell reads as a pattern, and a name it could match.
        let (mut bracketed, mut matchable) = (false, false);
        let mut pending = vec![(root.to_path_buf(), 0)];
        while let Some((directory, depth)) = pending.pop() {
            let Ok(entries) = std::fs::read_dir(&directory) else {
                return false;
            };
            for entry in entries {
                if *left == 0 || stop.is_some_and(|stop| Instant::now() >= stop) {
                    return false;
                }
                *left -= 1;
                let Ok(entry) = entry else { return false };
                let (Some(name), Ok(kind)) = (
                    entry.file_name().to_str().map(str::to_owned),
                    entry.file_type(),
                ) else {
                    return false;
                };
                if !self.passes(&name) || (kind.is_symlink() && listing.links) {
                    return false;
                }
                bracketed |= name.starts_with('[');
                matchable |= one_character_stem(&name);
                if self.split && bracketed && matchable {
                    return false;
                }
                if kind.is_dir() && listing.flat {
                    if name.trim_start_matches('.').contains('.') {
                        return false;
                    }
                } else if kind.is_dir() {
                    if depth == MAX_DEPTH {
                        return false;
                    }
                    pending.push((entry.path(), depth + 1));
                }
            }
        }
        true
    }

    /// Whether a name stays whole. Split, it may hold no blank, no `*` or `?`
    /// and no extended-pattern group, and may not start like an option.
    /// Brackets are read only as `[slug]` or `[slug].tsx`, which match a name
    /// with one character in their place, and the walk refuses a tree that has
    /// one. Quoted, only a line break could cut it, where
    /// `head` or `tail` picks a line, and a name Git spells in its own quotes
    /// would reach the reader as that spelling.
    fn passes(&self, name: &str) -> bool {
        if !self.split {
            let spelled = self.escaped && (!name.is_ascii() || name.contains(['"', '\\']));
            return !spelled && !name.chars().any(char::is_control) && !name.starts_with('-');
        }
        !name.starts_with('-')
            && !name.contains("@(")
            && !name.contains("+(")
            && plain_brackets(name)
            && name.chars().all(|c| {
                c.is_ascii_alphanumeric()
                    || matches!(
                        c,
                        '.' | '_' | '-' | '+' | '@' | '=' | ',' | '%' | ':' | '[' | ']' | '(' | ')'
                    )
            })
    }
}

/// Whether brackets, if any, open the name and close before its extension:
/// `[slug]`, `[...path]`, `[[...path]].tsx`.
fn plain_brackets(name: &str) -> bool {
    if !name.contains(['[', ']']) {
        return true;
    }
    let inner = name.trim_start_matches('[');
    let opened = name.len() - inner.len();
    let Some(close) = inner.find(']') else {
        return false;
    };
    let rest = &inner[close..];
    let after = rest.trim_start_matches(']');
    (1..=2).contains(&opened)
        && close > 0
        && rest.len() - after.len() == opened
        && (after.is_empty() || after.starts_with('.'))
        && !after.contains(['[', ']'])
}

/// Whether a bracket pattern [`plain_brackets`] accepts could match this name:
/// `s`, `s.tsx` or `s].tsx`.
fn one_character_stem(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name);
    stem.chars().count() == 1 || (stem.chars().count() == 2 && stem.ends_with(']'))
}

pub(super) fn patterned(text: &str) -> bool {
    text.contains(['*', '?', '['])
}
