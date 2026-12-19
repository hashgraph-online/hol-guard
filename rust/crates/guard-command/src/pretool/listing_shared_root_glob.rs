//! `ls -l` and `ls -d` of a pattern directly below a shared temporary root,
//! as in `ls -lt /tmp/*.log` or `ls -d /tmp/build-*`.
//!
//! The shell expands the pattern after Guard's screen, so any local user can
//! plant a matching name in `/tmp` in between. A plain `ls` follows a link
//! named on its command line when the link points at a directory, and lists
//! the directory it names, which is why such a pattern keeps its review.
//! GNU and BSD `ls` follow a command-line link only when none of `-l`, `-d`
//! and `-F` is given, so with `-l` or `-d` a planted link prints as the link
//! itself. What the listing shows is then only what the planting user wrote.

use std::path::Path;

/// Upper bound on the entries the shared root may hold for this proof. A
/// busy machine keeps thousands of names in `/tmp`; only a match is stat-ed.
const MAX_ROOT_ENTRIES: usize = 65_536;

/// Short options of GNU and BSD `ls` that take the next characters, or the
/// next word, as their value: `-w COLS`, `-T COLS`, `-I PATTERN`, `-D FORMAT`.
const VALUE_OPTIONS: [char; 4] = ['w', 'T', 'I', 'D'];

/// Whether `value` is a pattern for names directly below a shared temporary
/// root, and `arguments` keep `ls` from following a link named on the command
/// line and from walking below a match.
pub(super) fn link_free_shared_root_glob(
    value: &str,
    arguments: &[String],
    context: super::super::PathContext<'_>,
) -> bool {
    if !lists_links_themselves(arguments)
        || arguments
            .iter()
            .any(|argument| super::follows_links(argument) || super::is_recursive_flag(argument))
    {
        return false;
    }
    let Some((directory, pattern)) = value.rsplit_once('/') else {
        return false;
    };
    if !plain_absolute_directory(directory)
        || pattern.is_empty()
        || !pattern.contains(['*', '?', '['])
        // A `.`-led pattern can match `.` or `..`, which name the root itself
        // or the directory above it.
        || pattern.starts_with(['.', '['])
        || pattern.contains("**")
        || pattern.contains([
            '{', '}', '(', ')', '!', '#', '^', '~', '$', '`', '\\', '|', ';', '&', '<', '>', '\'',
            '"', '\n', '\r', '\0',
        ])
        || super::super::sensitive_path_argument(value)
        || super::super::search::literal_glob_names_sensitive_path(value)
    {
        return false;
    }
    let Ok(base) = std::fs::canonicalize(directory) else {
        return false;
    };
    super::super::listing_temporary::shared_temporary_root(&base)
        && settled_above(&base, context)
        && (lists_directories_themselves(arguments) || matches_list_safely(&base, pattern, context))
}

/// A spelling with no relative step, empty component or pattern character,
/// so the directory the shell expands in is the one canonicalized here.
fn plain_absolute_directory(directory: &str) -> bool {
    directory.starts_with('/')
        && directory.len() > 1
        && directory
            .split('/')
            .skip(1)
            .all(|component| !component.is_empty() && component != "." && component != "..")
        && !directory.contains([
            '*', '?', '[', ']', '{', '}', '~', '$', '`', '\\', '\n', '\0',
        ])
}

/// Every directory above the shared root belongs to the system and no other
/// user can replace an entry in it, so the root the shell expands in is the
/// one screened here.
fn settled_above(base: &Path, context: super::super::PathContext<'_>) -> bool {
    let owner = context.home_dir.and_then(super::glob_matches::home_owner);
    base.ancestors()
        .skip(1)
        .all(|ancestor| !super::glob_matches::another_user_may_replace(ancestor, owner))
}

/// The option words before `--`, with the value word an option takes
/// skipped.
fn option_clusters(arguments: &[String]) -> Vec<&str> {
    let mut clusters = Vec::new();
    let mut skip_next = false;
    for argument in arguments {
        if std::mem::take(&mut skip_next) {
            continue;
        }
        if argument == "--" {
            break;
        }
        let Some(cluster) = argument.strip_prefix('-') else {
            continue;
        };
        if cluster.starts_with('-') {
            clusters.push(argument.as_str());
            continue;
        }
        let end = cluster.find(VALUE_OPTIONS).unwrap_or(cluster.len());
        skip_next = end + 1 == cluster.len();
        clusters.push(&argument[..end + 1]);
    }
    clusters
}

/// Whether `-l` or `-d` is given, which stops `ls` following a command-line
/// link.
fn lists_links_themselves(arguments: &[String]) -> bool {
    option_clusters(arguments).iter().any(|cluster| {
        *cluster == "--directory" || (!cluster.starts_with("--") && cluster.contains(['l', 'd']))
    })
}

/// Whether `-d` is given, so a matched directory prints as itself and its
/// entries are never read.
fn lists_directories_themselves(arguments: &[String]) -> bool {
    option_clusters(arguments).iter().any(|cluster| {
        *cluster == "--directory" || (!cluster.starts_with("--") && cluster.contains('d'))
    })
}

/// Without `-d`, `ls -l` lists the entries of a matched directory that is not
/// a link. A directory another user plants holds only what that user wrote,
/// so only a match that is there now needs the listing screen.
fn matches_list_safely(base: &Path, pattern: &str, context: super::super::PathContext<'_>) -> bool {
    let Ok(entries) = std::fs::read_dir(base) else {
        return false;
    };
    for (seen, entry) in entries.enumerate() {
        if seen >= MAX_ROOT_ENTRIES {
            return false;
        }
        let Some(name) = entry
            .ok()
            .and_then(|entry| entry.file_name().into_string().ok())
        else {
            return false;
        };
        if !fixed_ends_may_match(pattern, &name)
            || !super::safe_reads::wildcard_may_match(pattern, &name)
        {
            continue;
        }
        let path = base.join(&name);
        let directory =
            std::fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.file_type().is_dir());
        if directory
            && !path.to_str().is_some_and(|text| {
                super::safe_reads::safe_listing_arguments(&[text.to_owned()], context)
            })
        {
            return false;
        }
    }
    true
}

/// A quick refusal for a name whose characters at the pattern's fixed start
/// or end are plain ASCII that differ from the pattern's, even ignoring case.
/// Every name it refuses the full match also refuses; a busy `/tmp` holds
/// thousands of names, and most fail on their first few characters.
fn fixed_ends_may_match(pattern: &str, name: &str) -> bool {
    let fixed = |pattern: &mut dyn Iterator<Item = char>, name: &mut dyn Iterator<Item = char>| {
        pattern
            .take_while(|token| !matches!(token, '*' | '?' | '['))
            .all(|token| {
                name.next().is_some_and(|other| {
                    !token.is_ascii() || !other.is_ascii() || token.eq_ignore_ascii_case(&other)
                })
            })
    };
    fixed(&mut pattern.chars(), &mut name.chars())
        && fixed(&mut pattern.chars().rev(), &mut name.chars().rev())
}

#[cfg(test)]
#[path = "listing_shared_root_glob_tests.rs"]
mod tests;
