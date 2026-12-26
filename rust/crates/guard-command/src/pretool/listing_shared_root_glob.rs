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

/// Short options of GNU and BSD `ls` this proof reads. Each changes only
/// which entries print and how, never which path `ls` opens. Options that take
/// a value, follow links, recurse or are unknown keep the review.
const SHORT_OPTIONS: &str = "aAlndtrhSsiogGFpUuckCxm1f";

/// Long options of GNU `ls` this proof reads, spelled in full. GNU `ls` also
/// accepts an unambiguous prefix, and a prefix keeps the review.
const LONG_OPTIONS: [&str; 11] = [
    "--all",
    "--almost-all",
    "--human-readable",
    "--si",
    "--reverse",
    "--size",
    "--inode",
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
        // `ls -l` lists a matched directory's children. A directory that is
        // there now passes the listing screen below. One that appears after
        // this check is not in that scan, so the pattern's own text must not
        // spell a credential name. The wider question, whether a `*` could
        // fill in some longer name that holds a marker, refuses every
        // `prefix-*.sh` whose prefix shares three letters with `private-key`.
        || (!directories_themselves
            && super::super::search::literal_glob_names_sensitive_path(value))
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

/// Every step of the spelled directory sits in a directory no other user can
/// change, and every link on the way belongs to root or the home owner, so
/// the shell expands in the root screened here. Another user's link in `/tmp`,
/// or any step below a folder another user may write, could be pointed
/// elsewhere after this check.
fn spelled_links_settled(directory: &str, context: super::super::PathContext<'_>) -> bool {
    let owner = context.home_dir.and_then(super::glob_matches::home_owner);
    settled_steps(Path::new(directory), owner, MAX_LINK_HOPS)
}

/// The most links one spelling may pass through, counting the links inside
/// each link's target.
const MAX_LINK_HOPS: usize = 8;

/// Whether every step of `path` and of every link target on the way is
/// settled. A link the home owner made can point through another user's link,
/// which that user may retarget after this check, so each target is walked
/// the same way as the spelling.
fn settled_steps(path: &Path, owner: Option<u32>, hops: usize) -> bool {
    path.ancestors().all(|step| {
        let settled_parent = step
            .parent()
            .is_none_or(|parent| !super::glob_matches::another_user_may_replace(parent, owner));
        match std::fs::symlink_metadata(step) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                settled_parent
                    && trusted_owner(&metadata, owner)
                    && hops > 0
                    && settled_target(step, owner, hops - 1)
            }
            Ok(_) => settled_parent,
            Err(_) => false,
        }
    })
}

/// Whether the target of the link at `step` is a plain path, read from the
/// link's folder when relative, whose own steps are settled.
fn settled_target(step: &Path, owner: Option<u32>, hops: usize) -> bool {
    let Ok(target) = std::fs::read_link(step) else {
        return false;
    };
    let Some(joined) = step.parent().map(|parent| parent.join(&target)) else {
        return false;
    };
    joined.to_str().is_some_and(plain_absolute_directory) && settled_steps(&joined, owner, hops)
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
fn link_free_options(arguments: &[String]) -> Option<bool> {
    let (mut long, mut directory, mut operand_seen) = (false, false, false);
    for argument in arguments {
        if argument == "--" {
            break;
        }
        // GNU `ls` reads an option after an operand, but with
        // `POSIXLY_CORRECT` set it reads it as another operand, so a late
        // `-l` may not be in force. Every option must come first.
        if operand_seen && argument.starts_with('-') && argument != "-" {
            return None;
        }
        if let Some(option) = argument.strip_prefix("--") {
            match option {
                "directory" => directory = true,
                "format=long" | "format=verbose" | "numeric-uid-gid" => long = true,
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
            operand_seen = true;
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
///
/// Only the end of a name carries its extension, so this asks whether the
/// pattern's last run after its final `*` can end in `.pem` and the like,
/// whatever stem comes before: `build-*-release.pem` can name
/// `build-prod-release.pem`. A `?` or a bracket class may stand for any
/// letter, and a pattern ending in `*` may end in anything.
fn pattern_may_name_key_file(pattern: &str) -> bool {
    let tokens = glob_tokens(pattern);
    let starred = tokens.iter().any(Option::is_none);
    let tail: Vec<Option<char>> = tokens
        .iter()
        .rev()
        .take_while(|token| token.is_some())
        .flatten()
        .copied()
        .collect();
    super::search::SECRET_EXTENSIONS.iter().any(|extension| {
        let suffix: Vec<char> = format!(".{extension}").chars().rev().collect();
        if tail.len() < suffix.len() && !starred {
            return false;
        }
        tail.iter()
            .zip(&suffix)
            .all(|(token, wanted)| token.is_none_or(|letter| letter.eq_ignore_ascii_case(wanted)))
    })
}

/// A glob as tokens: `None` for `*`, `Some(None)` for a letter `?` or a
/// bracket class may stand for, `Some(Some(c))` for a literal letter.
fn glob_tokens(pattern: &str) -> Vec<Option<Option<char>>> {
    let characters: Vec<char> = pattern.chars().collect();
    let mut tokens = Vec::new();
    let mut index = 0;
    while index < characters.len() {
        let token = match characters[index] {
            '*' => None,
            '?' => Some(None),
            '[' => {
                let from = index + 2;
                match characters
                    .get(from..)
                    .and_then(|rest| rest.iter().position(|&character| character == ']'))
                {
                    Some(offset) => {
                        index = from + offset;
                        Some(None)
                    }
                    None => Some(Some('[')),
                }
            }
            '\\' if index + 1 < characters.len() => {
                index += 1;
                Some(Some(characters[index]))
            }
            letter => Some(Some(letter)),
        };
        tokens.push(token);
        index += 1;
    }
    tokens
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
