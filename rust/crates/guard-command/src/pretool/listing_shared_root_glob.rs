//! `ls -l` and `ls -d` of a pattern directly below a shared temporary root,
//! as in `ls -la /tmp/*.sh` or `ls -d /tmp/build-*.sh`.
//!
//! The shell expands the pattern after Guard's screen, so any local user can
//! plant a matching name in `/tmp` in between. A plain `ls` follows a link
//! named on its command line when the link points at a directory, and lists
//! the directory it names, which is why such a pattern keeps its review.
//! GNU and BSD `ls` follow a command-line link only when none of `-l`, `-d`
//! and `-F` is given, so with `-l` or `-d` a planted link prints as the link
//! itself.
//!
//! `ls -d` prints the matched names and does not open a directory. `ls -l`
//! lists the children of a matched directory, including one that appears
//! after this screen. That long listing proceeds only when the pattern
//! cannot select a name the ordinary listing check would refuse.

use std::path::Path;

/// Upper bound on the entries the shared root may hold for this proof. A
/// busy machine keeps thousands of names in `/tmp`; only a match is stat-ed.
const MAX_ROOT_ENTRIES: usize = 65_536;

/// Short options of GNU and BSD `ls` this proof reads. Each changes only
/// which entries print and how, never which path `ls` opens. Options that take
/// a value, follow links, recurse or are unknown keep the review.
const SHORT_OPTIONS: &str = "aAlndtrhSsiogGFpUuckCxm1f";

/// Long options of GNU `ls` this proof reads, spelled in full. GNU `ls` also
/// accepts an unambiguous prefix, and a prefix keeps the review.
const LONG_OPTIONS: [&str; 12] = [
    "--all",
    "--almost-all",
    "--human-readable",
    "--si",
    "--reverse",
    "--size",
    "--inode",
    "--numeric-uid-gid",
    "--no-group",
    "--group-directories-first",
    "--directory",
    "--color",
];

/// Whether `value` is a pattern for names directly below a shared temporary
/// root, and `arguments` keep `ls` from following a link named on the command
/// line and from walking below a match.
pub(super) fn link_free_shared_root_glob(
    value: &str,
    arguments: &[String],
    context: super::super::PathContext<'_>,
) -> bool {
    let Some(directories_themselves) = link_free_options(arguments) else {
        return false;
    };
    let Some((directory, pattern)) = value.rsplit_once('/') else {
        return false;
    };
    if !plain_absolute_directory(directory)
        || pattern.is_empty()
        || !pattern.contains(['*', '?', '['])
        // A `.`-led pattern can match `.` or `..`, which name the root itself
        // or the directory above it.
        || pattern.starts_with('.')
        || pattern.contains("**")
        // A bracket class matches names the screens below would read
        // literally, so it keeps the review.
        || pattern.contains([
            '[', ']', '{', '}', '(', ')', '!', '#', '^', '~', '$', '`', '\\', '|', ';', '&', '<', '>', '\'',
            '"', '\n', '\r', '\0',
        ])
        || super::super::sensitive_path_argument(value)
        || super::super::search::literal_glob_names_sensitive_path(value)
        // `ls -l` lists a matched directory's children. A directory that
        // appears after this check is not in the scan below, so the pattern
        // itself must be unable to name a directory the listing check refuses.
        || (!directories_themselves
            && super::super::search::glob_can_select_sensitive_path(value))
        // A key container can appear after this check. The pattern itself
        // must be unable to name one, the same way a leaf listing screens
        // each matched file.
        || pattern_may_name_key_file(pattern)
    {
        return false;
    }
    let Ok(base) = std::fs::canonicalize(directory) else {
        return false;
    };
    super::super::listing_temporary::shared_temporary_root(&base)
        && settled_above(&base, context)
        && spelled_links_settled(directory, context)
        && matches_list_safely(&base, pattern, context, directories_themselves)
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

/// Every step of the spelled directory, and every step inside a link target
/// that spelling follows, sits in a directory no other user can change. A
/// link on the way belongs to root or the home owner. A trusted alias that
/// points through another user's link could be aimed elsewhere after this
/// check, so the walk follows each target instead of stopping at the spelling.
fn spelled_links_settled(directory: &str, context: super::super::PathContext<'_>) -> bool {
    let owner = context.home_dir.and_then(super::glob_matches::home_owner);
    let mut pending: Vec<std::ffi::OsString> = Path::new(directory)
        .components()
        .filter_map(|component| match component {
            std::path::Component::Normal(name) => Some(name.to_os_string()),
            std::path::Component::RootDir => None,
            _ => Some(std::ffi::OsString::new()),
        })
        .collect();
    if pending.iter().any(|name| name.is_empty()) {
        return false;
    }
    let mut current = Path::new("/").to_path_buf();
    let mut hops = 0_usize;
    while let Some(name) = pending.first().cloned() {
        pending.remove(0);
        current.push(&name);
        let settled_parent = current
            .parent()
            .is_none_or(|parent| !super::glob_matches::another_user_may_replace(parent, owner));
        let Ok(metadata) = std::fs::symlink_metadata(&current) else {
            return false;
        };
        if !settled_parent {
            return false;
        }
        if !metadata.file_type().is_symlink() {
            continue;
        }
        if !trusted_owner(&metadata, owner) {
            return false;
        }
        hops += 1;
        if hops > 16 {
            return false;
        }
        let Ok(target) = std::fs::read_link(&current) else {
            return false;
        };
        let next = if target.is_absolute() {
            Path::new("/").to_path_buf()
        } else {
            current
                .parent()
                .unwrap_or_else(|| Path::new("/"))
                .to_path_buf()
        };
        let mut rest = Vec::new();
        for component in target.components() {
            match component {
                std::path::Component::RootDir | std::path::Component::CurDir => {}
                std::path::Component::Normal(part) => rest.push(part.to_os_string()),
                _ => return false,
            }
        }
        rest.append(&mut pending);
        pending = rest;
        current = next;
    }
    true
}

#[cfg(unix)]
fn trusted_owner(metadata: &std::fs::Metadata, owner: Option<u32>) -> bool {
    use std::os::unix::fs::MetadataExt;
    metadata.uid() == 0 || Some(metadata.uid()) == owner
}

#[cfg(not(unix))]
fn trusted_owner(_metadata: &std::fs::Metadata, _owner: Option<u32>) -> bool {
    false
}

/// Whether the options leave `ls` listing a command-line link as the link
/// itself, and if so whether `-d` lists matched directories as themselves.
/// `-d` keeps a link unfollowed whatever the format; otherwise the last format
/// option decides, as in `ls`, so `-lC`, `-l1` and `-lf` follow links again.
/// GNU `ls` with `POSIXLY_CORRECT` stops reading options at the first operand,
/// so a protective flag after an operand does not count.
fn link_free_options(arguments: &[String]) -> Option<bool> {
    let (mut long, mut directory) = (false, false);
    let mut seen_operand = false;
    for argument in arguments {
        if argument == "--" {
            break;
        }
        if seen_operand {
            if argument.starts_with('-') {
                return None;
            }
            continue;
        }
        if argument == "-" {
            return None;
        }
        if !argument.starts_with('-') {
            seen_operand = true;
            continue;
        }
        if let Some(option) = argument.strip_prefix("--") {
            match option {
                "directory" => directory = true,
                "format=long" | "format=verbose" => long = true,
                "format=across"
                | "format=commas"
                | "format=horizontal"
                | "format=single-column"
                | "format=vertical" => long = false,
                "color=auto" | "color=always" | "color=never" => {}
                _ if LONG_OPTIONS.contains(&argument.as_str()) => {}
                _ => return None,
            }
            continue;
        }
        let Some(cluster) = argument.strip_prefix('-') else {
            continue;
        };
        if cluster.is_empty() {
            return None;
        }
        for letter in cluster.chars() {
            match letter {
                'd' => directory = true,
                // `-o` is the long format in GNU and macOS `ls`, but on
                // FreeBSD it only adds file flags to `-l`, so it counts for
                // neither.
                'l' | 'n' => long = true,
                'C' | 'x' | 'm' | '1' | 'f' => long = false,
                _ if SHORT_OPTIONS.contains(letter) => {}
                _ => return None,
            }
        }
    }
    (long || directory).then_some(directory)
}

/// Without `-d`, `ls -l` lists the entries of a matched directory that is not
/// a link. The pattern check above keeps a later name from selecting a
/// directory the listing screen refuses; a directory that is there now still
/// has to pass that screen. With `-d` a match prints only its own name, and
/// only a match that holds the declared home keeps the review, as a listing
/// of the home tree does.
fn matches_list_safely(
    base: &Path,
    pattern: &str,
    context: super::super::PathContext<'_>,
    directories_themselves: bool,
) -> bool {
    let home = context
        .home_dir
        .map(|home| std::fs::canonicalize(home).unwrap_or_else(|_| Path::new(home).to_path_buf()));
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
        let listed = if directories_themselves {
            !home.as_ref().is_some_and(|home| home.starts_with(&path))
        } else {
            path.to_str().is_some_and(|text| {
                super::safe_reads::safe_listing_arguments(&[text.to_owned()], context)
            })
        };
        if directory && !listed {
            return false;
        }
        if !directory
            && (super::search::key_file_name(&name)
                || path
                    .to_str()
                    .is_some_and(super::super::sensitive_read_path_argument))
        {
            return false;
        }
    }
    true
}

/// Whether `pattern` can match a key or certificate name such as `server.pem`.
/// A fixed suffix that is not one of those extensions cannot.
fn pattern_may_name_key_file(pattern: &str) -> bool {
    let prefix: String = pattern
        .chars()
        .take_while(|character| !matches!(character, '*' | '?'))
        .collect();
    super::search::SECRET_EXTENSIONS.iter().any(|extension| {
        let candidate = format!("{prefix}key.{extension}");
        super::safe_reads::wildcard_may_match(pattern, &candidate)
    })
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
