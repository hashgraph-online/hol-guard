//! Which entries one `path` string of an Oh My Pi search tool names. The host
//! also takes several paths flattened into one string, so a proof of the
//! string's first folder says nothing about the rest of it.

use super::{directory_review, GenericSignals, OmpContext};
use guard_contracts::PreToolResultV1;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// Maximum entries proven from one `path`.
const MAX_SEARCH_TARGETS: usize = 32;

/// How many parts must name something that exists before the host splits.
#[derive(Clone, Copy)]
enum Existing {
    Some,
    All,
}

/// The entries an OMP search tool walks for one `path` string, modeled on the
/// host's `splitDelimitedPathEntry`. A string that names an existing path is
/// kept whole. Otherwise a top-level `;` always splits it, a comma splits it
/// when some part exists, and whitespace, alone or mixed with commas, splits
/// it when every part does: `src/*.ts vault` searches both. Each returned
/// entry still needs its own proof. `None` keeps review when the host's split
/// could differ from this one.
pub(super) fn search_targets<'a>(
    target: &'a str,
    context: &OmpContext<'_>,
) -> Option<Vec<&'a str>> {
    let whole = || Some(vec![target]);
    let trimmed = target.trim();
    if !has_separator(trimmed) {
        return whole();
    }
    // A URL is split only into other URLs, and only on `;`.
    if !target.contains(';') && starts_with_scheme(target) {
        return whole();
    }
    if trimmed != target
        || target.starts_with('[')
        || target.contains(['\\', '"', '\0', '\n', '\r', '\u{feff}', '\u{85}'])
    {
        return None;
    }
    if opens(target, context)? {
        return whole();
    }
    if selects_lines_of_a_path(target, context)? {
        // The host cuts this string at a `;` before it reads the selector.
        return if target.contains(';') { None } else { whole() };
    }
    if let Some(parts) = split(target, |c| c == ';') {
        return bounded(parts);
    }
    for (separator, needed) in [
        ((|c| c == ',') as fn(char) -> bool, Existing::Some),
        (char::is_whitespace, Existing::All),
        (|c| c == ',' || c.is_whitespace(), Existing::All),
    ] {
        let Some(parts) = split(target, separator) else {
            continue;
        };
        let existing = parts
            .iter()
            .map(|part| fixed_folder_exists(part, context))
            .collect::<Option<Vec<bool>>>()?;
        let splits = match needed {
            Existing::Some => existing.contains(&true),
            Existing::All => !existing.contains(&false),
        };
        if splits {
            return bounded(parts);
        }
    }
    whole()
}

/// The entries `grep` searches: a `!glob` entry with no file of that name
/// only leaves files out, and a list of nothing else searches the session
/// folder. One with a parent segment or a selector stays an entry to prove.
pub(super) fn without_exclusions<'a>(
    targets: Vec<&'a str>,
    context: &OmpContext<'_>,
) -> Vec<&'a str> {
    let excludes = |entry: &str| {
        entry.len() > 1
            && entry.starts_with('!')
            && !entry.contains("..")
            && !entry.contains([':', '\\', '"'])
            && exists(entry, context) == Some(false)
    };
    let searched: Vec<&str> = targets
        .into_iter()
        .filter(|entry| !excludes(entry))
        .collect();
    if searched.is_empty() {
        vec!["."]
    } else {
        searched
    }
}

/// Review for an unproven search whose `path` string the host does not search
/// as that one name. The string itself names no file, so the single-file
/// proof that follows would clear a name nobody opens: `src,vault` searches
/// `vault`, and `!notes` searches the whole session folder.
pub(super) fn unproven_list_review(
    signals: &GenericSignals,
    context: &OmpContext<'_>,
) -> Option<PreToolResultV1> {
    let [path] = signals.path_values.as_slice() else {
        return None;
    };
    let named = path.trim() == path
        && match search_targets(path, context) {
            Some(targets) => without_exclusions(targets, context) == [path.as_str()],
            None => !has_separator(path),
        };
    (!named).then(|| directory_review(context))
}

fn bounded(parts: Vec<&str>) -> Option<Vec<&str>> {
    (!parts.is_empty() && parts.len() <= MAX_SEARCH_TARGETS).then_some(parts)
}

fn starts_with_scheme(target: &str) -> bool {
    target.split_once("://").is_some_and(|(scheme, _)| {
        !scheme.is_empty() && scheme.bytes().all(|byte| byte.is_ascii_alphanumeric())
    })
}

fn has_separator(target: &str) -> bool {
    split(target, |c| matches!(c, ',' | ';') || c.is_whitespace()).is_some()
}

/// `target` cut at every `separator` outside braces, with empty parts left
/// out; `None` when nothing cuts it.
fn split(target: &str, separator: impl Fn(char) -> bool) -> Option<Vec<&str>> {
    let mut depth = 0_usize;
    let mut start = 0;
    let mut cut = false;
    let mut parts = Vec::new();
    for (index, character) in target.char_indices() {
        match character {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            _ if depth == 0 && separator(character) => {
                parts.push(target[start..index].trim());
                start = index + character.len_utf8();
                cut = true;
            }
            _ => {}
        }
    }
    parts.push(target[start..].trim());
    parts.retain(|part| !part.is_empty());
    cut.then_some(parts)
}

/// Whether `entry`, read as one literal path, names an entry, be it only a
/// broken link. `None` when the lookup fails in a way that does not say.
fn exists(entry: &str, context: &OmpContext<'_>) -> Option<bool> {
    looked_up(std::fs::symlink_metadata(literal_path(entry, context)?))
}

/// Whether `entry`, read as one literal path, leads to something to search.
fn opens(entry: &str, context: &OmpContext<'_>) -> Option<bool> {
    looked_up(std::fs::metadata(literal_path(entry, context)?))
}

fn literal_path(entry: &str, context: &OmpContext<'_>) -> Option<PathBuf> {
    Some(match entry.strip_prefix("~/") {
        Some(rest) => Path::new(context.path.home_dir?).join(rest),
        None => Path::new(context.path.cwd?).join(entry),
    })
}

fn looked_up(metadata: std::io::Result<std::fs::Metadata>) -> Option<bool> {
    match metadata {
        Ok(_) => Some(true),
        // A list too long to look up as one path names no entry, and a part
        // below a regular file names none either.
        Err(error) => matches!(
            error.kind(),
            ErrorKind::NotFound | ErrorKind::NotADirectory | ErrorKind::InvalidFilename
        )
        .then_some(false),
    }
}

/// Whether `target` is an existing path and a line selector, such as
/// `src/app.ts:1-20,40-60`: the comma belongs to the selector.
fn selects_lines_of_a_path(target: &str, context: &OmpContext<'_>) -> Option<bool> {
    for (index, _) in target.match_indices(':') {
        let (path, selector) = (&target[..index], &target[index + 1..]);
        let one_selector = !has_separator(selector)
            || selector
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b',' | b':' | b'+' | b'-'));
        if one_selector && !path.is_empty() && opens(path, context)? {
            return Some(true);
        }
    }
    Some(false)
}

/// Whether the folder `part` is searched from exists: the part itself, or
/// what comes before its first glob segment. `None` for a spelling the host
/// rewrites before it looks.
fn fixed_folder_exists(part: &str, context: &OmpContext<'_>) -> Option<bool> {
    if part.starts_with('@')
        || part.contains(':')
        || part.split('/').any(|segment| segment == "..")
        || (part.starts_with('~') && part != "~" && !part.starts_with("~/"))
    {
        return None;
    }
    let folder = match part.find(['*', '?', '[', '{']) {
        Some(index) => part[..index]
            .rsplit_once('/')
            .map_or("", |(folder, _)| folder),
        None => part,
    };
    if folder.is_empty() || folder == "~" {
        return Some(true);
    }
    exists(folder, context)
}
