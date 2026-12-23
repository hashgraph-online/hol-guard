//! What a fresh checkout holds at one path before anything else writes to it:
//! the proof behind `git worktree add <path> <ref> && ln -s <dir>
//! <path>/<sub>/<name>`, which shares a dependency directory with the new
//! checkout. Right after the add, the checkout holds exactly the tree of the
//! commit it checked out, since the worktree proof has already ruled out
//! hooks and filters that could write anything else.

use std::path::Path;
use std::time::Instant;

use unicode_normalization::char::is_combining_mark;
use unicode_normalization::UnicodeNormalization;

use super::{git_query_with_args, prepared_git_command};

/// Whether `parent` (`""` for the checkout root) is a directory the commit
/// tracks, reached through tracked directories only, and the commit tracks
/// no entry named `name` in it under any letter case. A tracked symbolic
/// link on the way is refused: `ln` would follow it out of the checkout. So
/// is a folder another entry of its tree names under a different case, which
/// a case-insensitive checkout merges with that entry.
/// `None` is doubt.
#[allow(clippy::too_many_arguments)]
pub(in super::super) fn tracked_directory_with_free_name(
    executable: &str,
    leading: &[String],
    commit: &str,
    parent: &str,
    name: &str,
    context: super::super::PathContext<'_>,
    deadline: Option<Instant>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> Option<bool> {
    let probe_deadline = Instant::now() + super::super::git_probe::PROBE_BUDGET;
    let deadline = deadline.unwrap_or(probe_deadline).min(probe_deadline);
    if Instant::now() >= deadline || name.is_empty() || Path::new(parent).is_absolute() {
        return None;
    }
    let (base, _binary, _cwd, _home) =
        prepared_git_command(executable, context, execution_environment)?;
    // Each level is listed by object name, so the probe's working directory
    // filters nothing out, and the walk sees every entry a case-insensitive
    // checkout would merge into one directory.
    let mut tree = format!("{commit}^{{tree}}");
    let components = parent.split('/').filter(|component| !component.is_empty());
    for component in components {
        if matches!(component, "." | "..") || !component.is_ascii() {
            return Some(false);
        }
        let entries = tree_entries(&base, leading, &tree, deadline)?;
        let mut colliding = entries
            .iter()
            .filter(|entry| may_collide(&entry.name, component));
        // One entry may take this name, spelled exactly, and it must be a
        // directory: a link or submodule there would lead out of the tree.
        match (colliding.next(), colliding.next()) {
            (Some(entry), None) if entry.name == component.as_bytes() && entry.mode == "040000" => {
                tree = entry.object.clone();
            }
            _ => return Some(false),
        }
    }
    if !name.is_ascii() {
        return Some(false);
    }
    let entries = tree_entries(&base, leading, &tree, deadline)?;
    Some(!entries.iter().any(|entry| may_collide(&entry.name, name)))
}

/// What a fresh checkout holds at one tracked path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in super::super) enum CheckoutEntry {
    /// A regular file, or a directory, reached through tracked directories
    /// only. `parts` empty names the checkout root.
    Plain,
    /// Nothing the commit tracks: the path is not in the new checkout.
    Absent,
    /// A symbolic link or submodule on the way, or a name another entry
    /// could share on a case-insensitive checkout. A read there could leave
    /// the tree the commit holds.
    Unsafe,
}

/// What the commit holds at `parts` below the checkout root. `None` is doubt.
#[allow(clippy::too_many_arguments)]
pub(in super::super) fn tracked_checkout_entry(
    executable: &str,
    leading: &[String],
    commit: &str,
    parts: &[&str],
    context: super::super::PathContext<'_>,
    deadline: Option<Instant>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> Option<CheckoutEntry> {
    let probe_deadline = Instant::now() + super::super::git_probe::PROBE_BUDGET;
    let deadline = deadline.unwrap_or(probe_deadline).min(probe_deadline);
    if Instant::now() >= deadline {
        return None;
    }
    if parts.is_empty() {
        return Some(CheckoutEntry::Plain);
    }
    let (base, _binary, _cwd, _home) =
        prepared_git_command(executable, context, execution_environment)?;
    checkout_object(&base, leading, commit, parts, deadline).map(|(entry, _)| entry)
}

/// Whether the working tree below `root` holds, at `parts`, exactly the bytes
/// the commit stores there: the same blob for a file, and for a directory
/// every file of the commit's tree at its own path, with no link on the way.
/// A screen that reads the working-tree copy then reads what the checkout
/// will hold, provided the checkout writes blobs unconverted, which
/// [`checkout_writes_blob_bytes`] proves once for every path. Extra
/// working-tree files only add to what the screen reads.
#[allow(clippy::too_many_arguments)]
pub(in super::super) fn checkout_matches_working_tree(
    executable: &str,
    leading: &[String],
    commit: &str,
    parts: &[&str],
    root: &Path,
    context: super::super::PathContext<'_>,
    deadline: Option<Instant>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> bool {
    let probe_deadline = Instant::now() + super::super::git_probe::PROBE_BUDGET;
    let deadline = deadline.unwrap_or(probe_deadline).min(probe_deadline);
    if Instant::now() >= deadline || parts.is_empty() {
        return false;
    }
    let Some((base, _binary, _cwd, _home)) =
        prepared_git_command(executable, context, execution_environment)
    else {
        return false;
    };
    let Some((CheckoutEntry::Plain, Some((mode, object)))) =
        checkout_object(&base, leading, commit, parts, deadline)
    else {
        return false;
    };
    let path = parts
        .iter()
        .fold(root.to_path_buf(), |path, name| path.join(name));
    let files = if mode == "040000" {
        let Some(entries) = listed_entries(
            &base,
            leading,
            &["ls-tree", "-z", "-r", "--full-tree", &object],
            deadline,
        ) else {
            return false;
        };
        if entries.is_empty() || entries.len() > MAX_COMPARED_FILES {
            return false;
        }
        let mut files = Vec::with_capacity(entries.len());
        for entry in entries {
            let Some(name) = std::str::from_utf8(&entry.name)
                .ok()
                .filter(|name| name.is_ascii() && !name.contains('\\'))
            else {
                return false;
            };
            if !matches!(entry.mode.as_str(), "100644" | "100755") {
                return false;
            }
            files.push((
                name.split('/')
                    .fold(path.clone(), |path, part| path.join(part)),
                entry.object,
            ));
        }
        files
    } else {
        vec![(path, object)]
    };
    files_hold_blobs(&base, leading, &files, deadline)
}

/// Whether the checkout writes each tracked file as its blob's exact bytes.
/// The answer reads the configuration and every attribute source of the
/// commit, none of which depends on the path read, so a caller asks once.
pub(in super::super) fn checkout_writes_blob_bytes(
    executable: &str,
    leading: &[String],
    commit: &str,
    context: super::super::PathContext<'_>,
    deadline: Option<Instant>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> bool {
    let probe_deadline = Instant::now() + super::super::git_probe::PROBE_BUDGET;
    let deadline = deadline.unwrap_or(probe_deadline).min(probe_deadline);
    if Instant::now() >= deadline {
        return false;
    }
    let Some((base, _binary, cwd, home)) =
        prepared_git_command(executable, context, execution_environment)
    else {
        return false;
    };
    super::line_endings::checkout_writes_blob_bytes(
        &base,
        leading,
        commit,
        &cwd,
        &home,
        execution_environment,
        deadline,
    )
}

/// Directories larger than this keep the review rather than hashing them.
const MAX_COMPARED_FILES: usize = 1024;
const MAX_COMPARED_BYTES: u64 = 16 * 1024 * 1024;

/// Each path is a regular file reached without a link, whose raw bytes hash
/// to the paired blob. `--no-filters` hashes the bytes on disk, the ones a
/// reader opens, without running a clean filter or line-ending conversion.
fn files_hold_blobs(
    base: &std::process::Command,
    leading: &[String],
    files: &[(std::path::PathBuf, String)],
    deadline: Instant,
) -> bool {
    let mut total = 0_u64;
    for (path, _) in files {
        let Ok(metadata) = std::fs::symlink_metadata(path) else {
            return false;
        };
        total = total.saturating_add(metadata.len());
        if !metadata.is_file()
            || total > MAX_COMPARED_BYTES
            || std::fs::canonicalize(path).ok().as_deref() != Some(path.as_path())
        {
            return false;
        }
    }
    files.chunks(64).all(|chunk| {
        // Git for Windows cannot open a `\\?\` verbatim path, which is the
        // spelling the canonical checkout root gives these paths; hand it the
        // drive spelling of the same file.
        let Some(paths) = chunk
            .iter()
            .map(|(path, _)| {
                crate::runtime_read_paths::strip_verbatim_prefix(path.clone())
                    .into_os_string()
                    .into_string()
                    .ok()
            })
            .collect::<Option<Vec<_>>>()
        else {
            return false;
        };
        let mut arguments = vec!["hash-object", "--no-filters", "--"];
        arguments.extend(paths.iter().map(String::as_str));
        let Some((status, output)) = git_query_with_args(
            base,
            leading,
            &arguments,
            deadline,
            128 * chunk.len() as u64,
        ) else {
            return false;
        };
        let Ok(output) = std::str::from_utf8(&output) else {
            return false;
        };
        let hashes: Vec<&str> = output.lines().collect();
        status.success()
            && hashes.len() == chunk.len()
            && hashes
                .iter()
                .zip(chunk)
                .all(|(hash, (_, object))| hash.eq_ignore_ascii_case(object))
    })
}

/// The entry at `parts` and, for a file or directory reached through
/// tracked directories only, its mode and object name.
type CheckoutObject = (CheckoutEntry, Option<(String, String)>);

fn checkout_object(
    base: &std::process::Command,
    leading: &[String],
    commit: &str,
    parts: &[&str],
    deadline: Instant,
) -> Option<CheckoutObject> {
    let mut tree = format!("{commit}^{{tree}}");
    let mut found = None;
    for (index, part) in parts.iter().enumerate() {
        if part.is_empty() || matches!(*part, "." | "..") || !part.is_ascii() {
            return Some((CheckoutEntry::Unsafe, None));
        }
        let entries = tree_entries(base, leading, &tree, deadline)?;
        let mut colliding = entries
            .iter()
            .filter(|entry| may_collide(&entry.name, part));
        let entry = match (colliding.next(), colliding.next()) {
            (None, _) => return Some((CheckoutEntry::Absent, None)),
            (Some(entry), None) if entry.name == part.as_bytes() => entry,
            _ => return Some((CheckoutEntry::Unsafe, None)),
        };
        let last = index + 1 == parts.len();
        match entry.mode.as_str() {
            "040000" => tree = entry.object.clone(),
            "100644" | "100755" if last => {}
            _ => return Some((CheckoutEntry::Unsafe, None)),
        }
        found = Some((entry.mode.clone(), entry.object.clone()));
    }
    Some((CheckoutEntry::Plain, found))
}

struct TreeEntry {
    mode: String,
    object: String,
    name: Vec<u8>,
}

/// Every entry of one tree object, as `ls-tree -z` prints it.
fn tree_entries(
    base: &std::process::Command,
    leading: &[String],
    tree: &str,
    deadline: Instant,
) -> Option<Vec<TreeEntry>> {
    listed_entries(
        base,
        leading,
        &["ls-tree", "-z", "--full-tree", tree],
        deadline,
    )
}

/// The entries an `ls-tree -z` query prints.
fn listed_entries(
    base: &std::process::Command,
    leading: &[String],
    arguments: &[&str],
    deadline: Instant,
) -> Option<Vec<TreeEntry>> {
    let (status, listing) = git_query_with_args(
        base,
        leading,
        arguments,
        deadline,
        super::super::git_probe::LISTING_LIMIT,
    )?;
    if !status.success() {
        return None;
    }
    listing
        .split(|byte| *byte == 0)
        .filter(|record| !record.is_empty())
        .map(|record| {
            let tab = record.iter().position(|byte| *byte == b'\t')?;
            let header = std::str::from_utf8(&record[..tab]).ok()?;
            let mut fields = header.split(' ');
            let (Some(mode), Some(_kind), Some(object), None) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                return None;
            };
            Some(TreeEntry {
                mode: mode.to_owned(),
                object: object.to_owned(),
                name: record[tab + 1..].to_vec(),
            })
        })
        .collect()
}

/// Whether a case-insensitive filesystem could store `entry` and the ASCII
/// `wanted` as one name.
///
/// Unicode case folding and normalization can map a non-ASCII name onto an
/// ASCII one: the Kelvin sign folds to `k`, `ſ` to `s`, `ﬁ` to `fi`, and
/// some filesystems skip joiners and other ignorable code points when they
/// compare names. A non-ASCII name is therefore treated as colliding unless
/// its decomposed, case-folded form still holds a non-ASCII letter, digit or
/// combining mark that no filesystem ignores. Such a character survives
/// every fold, so the name can never equal an ASCII one: `café.ts` keeps the
/// accent's combining mark and stays apart from `one.ts`. A name that is not
/// UTF-8 is treated as colliding.
fn may_collide(entry: &[u8], wanted: &str) -> bool {
    if entry.is_ascii() {
        return entry.eq_ignore_ascii_case(wanted.as_bytes());
    }
    let Ok(name) = std::str::from_utf8(entry) else {
        return true;
    };
    let decomposed: String = name.nfd().collect();
    !caseless::default_case_fold_str(&decomposed)
        .nfd()
        .any(sets_name_apart)
}

/// A character no case fold, normalization or ignorable-character rule turns
/// into ASCII or drops from a name. The dotless `i` is left out too: its
/// upper case, which some filesystems compare instead of the folded name, is
/// ASCII `I`.
fn sets_name_apart(character: char) -> bool {
    !character.is_ascii()
        && character != '\u{131}'
        && !default_ignorable(character)
        && (character.is_alphanumeric() || is_combining_mark(character))
}

/// Default-ignorable code points that are letters or combining marks:
/// Hangul fillers, the combining grapheme joiner, Khmer inherent vowels,
/// Mongolian free variation selectors and the variation selectors.
fn default_ignorable(character: char) -> bool {
    matches!(
        character,
        '\u{034F}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E0FFF}'
    )
}

#[cfg(test)]
mod collision_tests {
    use super::may_collide;

    #[test]
    fn an_accented_name_cannot_take_an_ascii_name() {
        assert!(!may_collide("caf\u{e9}.ts".as_bytes(), "one.ts"));
        assert!(!may_collide("cafe\u{301}.ts".as_bytes(), "cafe.ts"));
        assert!(!may_collide("\u{65e5}\u{672c}.md".as_bytes(), "README.md"));
    }

    #[test]
    fn names_that_fold_or_normalize_to_ascii_still_collide() {
        assert!(may_collide("ONE.TS".as_bytes(), "one.ts"));
        assert!(may_collide("\u{212A}eep.ts".as_bytes(), "keep.ts"));
        assert!(may_collide("\u{17F}rc".as_bytes(), "src"));
        assert!(may_collide("\u{FB01}le.ts".as_bytes(), "file.ts"));
        assert!(may_collide("\u{131}ndex.ts".as_bytes(), "index.ts"));
        assert!(may_collide("o\u{200D}ne.ts".as_bytes(), "one.ts"));
        assert!(may_collide("o\u{34F}ne.ts".as_bytes(), "one.ts"));
        assert!(may_collide("one\u{FE0F}.ts".as_bytes(), "one.ts"));
        assert!(may_collide("one\u{FF0E}ts".as_bytes(), "one.ts"));
        assert!(may_collide(b"one\xff.ts", "one.ts"));
    }

    #[test]
    fn a_different_ascii_name_does_not_collide() {
        assert!(!may_collide(b"two.ts", "one.ts"));
    }
}
