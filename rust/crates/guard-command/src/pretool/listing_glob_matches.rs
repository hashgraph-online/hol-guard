//! A plain `ls` of an absolute or home glob, judged by the names it expands
//! to.
//!
//! `ls ~/.nvm/versions/node/v25.2.1/bin` lists an installed toolchain without
//! a review, but `ls ~/.nvm/versions/node/*/bin`, which an agent types when it
//! does not know the installed version, asked for one: the glob expansion
//! only reads below a repository. The shell hands `ls` the paths the pattern
//! matches, so the glob lists exactly what the same `ls` with those paths
//! typed out lists. This screen expands the pattern itself and admits it only
//! when that typed-out listing is admitted.
//!
//! The expansion is a superset of what any shell option can produce. A
//! pattern component is matched without case, as `nocaseglob` matches. A
//! hidden entry the component could match under `dotglob`, a name that is
//! not ASCII, `**`, a bracket class, an extended glob and `.` or `..` are all
//! refused, as is a pattern that matches nothing, which `nullglob` would
//! drop. A recursive listing never reaches this screen.
//!
//! A pattern component always has another word after it, so the shell can
//! only match it with a directory: `*/rust` never expands through a file
//! called `notes.txt`, because `notes.txt/rust` names nothing. Such a file is
//! skipped, a hidden one such as `.DS_Store` too, which lets
//! `ls -d ~/code/*/rust` and `ls ~/.cargo/registry/src/*/pkg/src` list the
//! directories they name. A hidden directory or a link the pattern matches is
//! still refused, and so is a pattern expanded in a directory anyone may
//! write, where another user could plant a link after this check.
//!
//! The listed word may be a regular file, as in
//! `ls ~/.rustup/toolchains/*/bin/rustfmt` or `ls ~/work/*/notes.md`: each
//! typed-out path then takes the proof `ls` of that file takes, and a link
//! there is still refused. The listed word may also be a pattern below a
//! folder pattern, as in `ls -d ~/work/*/notes*`: each folder it reaches then
//! takes the proof of that leaf pattern typed below it.

use crate::pretool::{safe_reads, PathContext};
use std::path::{Component, Path, PathBuf};

/// Entries read from one directory while matching a component.
const MAX_ENTRIES: usize = 512;
/// Paths a pattern may expand to.
const MAX_MATCHES: usize = 32;
/// Directories a middle pattern component may match before the words after
/// it narrow them down to the listed paths.
const MAX_CANDIDATES: usize = 512;
/// Entries read across every directory one expansion inspects.
const MAX_INSPECTED: usize = 4096;

/// Whether `ls` of the glob `value`, with the option words in `arguments`,
/// lists only what the same `ls` of every path the glob matches lists.
pub(in crate::pretool) fn lists_like_its_matches(
    value: &str,
    arguments: &[String],
    context: PathContext<'_>,
) -> bool {
    lists_like_matches(value, arguments, context, false)
}

/// As [`lists_like_its_matches`], and the pattern matches at least one name
/// now. Under `nullglob` a pattern that matches nothing vanishes, and a
/// command such as `du` then reads its working directory instead.
pub(in crate::pretool) fn lists_like_its_present_matches(
    value: &str,
    arguments: &[String],
    context: PathContext<'_>,
) -> bool {
    lists_like_matches(value, arguments, context, true)
}

fn lists_like_matches(
    value: &str,
    arguments: &[String],
    context: PathContext<'_>,
    require_match: bool,
) -> bool {
    if let Some(listed) = leaf_patterns_list_like_their_folders(value, context, require_match) {
        return listed;
    }
    let Some(matches) = expand(value, context, false) else {
        return false;
    };
    // Every match is a real directory or a regular file, and the typed-out
    // listing of those paths is judged below, as `ls` of each typed path is.
    if !matches.iter().all(|path| {
        std::fs::symlink_metadata(path)
            .is_ok_and(|metadata| metadata.is_dir() || metadata.is_file())
            || crate::pretool::home_program_metadata::home_program_metadata(path, context)
    }) {
        return false;
    }
    let typed: Vec<String> = arguments
        .iter()
        .filter(|argument| argument.starts_with('-') && argument.as_str() != "--")
        .cloned()
        .chain(matches)
        .collect();
    safe_reads::safe_listing_arguments(&typed, context)
}

/// A pattern for a folder followed by a pattern for the listed name, as in
/// `ls -d ~/work/*/notes*`. The folder pattern expands, as above, to the real
/// directories it names, and each `directory/pattern` then takes the proof
/// the same leaf pattern typed below that directory takes. A link among the
/// names the leaf matches keeps its review, as a link the folder pattern
/// matches does. With `require_match`, some folder must hold a match now.
/// `None` when the value is not of this shape.
fn leaf_patterns_list_like_their_folders(
    value: &str,
    context: PathContext<'_>,
    require_match: bool,
) -> Option<bool> {
    let trimmed = value.trim_end_matches('/');
    let (folders, leaf) = trimmed.rsplit_once('/')?;
    if !leaf.contains(['*', '?']) || !folders.contains(['*', '?']) {
        return None;
    }
    // A leaf that names hidden entries is judged only below a folder that
    // is typed out, as `ls ~/work/run/.s.PGSQL*` is.
    if leaf.starts_with('.') {
        return Some(false);
    }
    let slash = &value[trimmed.len()..];
    let Some(directories) = expand(folders, context, true) else {
        return Some(false);
    };
    let mut matched = 0_usize;
    Some(
        directories.iter().all(|directory| {
            std::fs::symlink_metadata(directory).is_ok_and(|metadata| metadata.is_dir())
                && leaf_matches_hold_no_link(Path::new(directory), leaf).is_some_and(|count| {
                    matched += count;
                    true
                })
                && super::listable_glob(&format!("{directory}/{leaf}{slash}"), context)
        }) && (!require_match || matched > 0),
    )
}

/// How many entries of `directory` the leaf pattern matches, matched without
/// case as `nocaseglob` would, or `None` when one of them is a link or the
/// directory cannot be read within the entry budget.
fn leaf_matches_hold_no_link(directory: &Path, leaf: &str) -> Option<usize> {
    let pattern = leaf.to_ascii_lowercase();
    let mut count = 0_usize;
    for (inspected, entry) in std::fs::read_dir(directory).ok()?.enumerate() {
        if inspected >= MAX_ENTRIES {
            return None;
        }
        let entry = entry.ok()?;
        let name = entry.file_name();
        let name = name.to_string_lossy().to_ascii_lowercase();
        if !matches(pattern.as_bytes(), name.as_bytes()) {
            continue;
        }
        if entry.file_type().ok()?.is_symlink() {
            return None;
        }
        count += 1;
    }
    Some(count)
}

/// The absolute paths `value` expands to, or `None` when the expansion is
/// not one this screen can bound. With `folders`, another word follows
/// `value`, so its last component may be a pattern and matches only the
/// directories the shell would continue through.
fn expand(value: &str, context: PathContext<'_>, folders: bool) -> Option<Vec<String>> {
    if value.len() > 4096
        || value.contains([
            '$', '`', '|', ';', '&', '<', '>', '\n', '\r', '\0', '\\', '[', ']', '{', '}', '(',
            ')', '!', '#', '^', '\'', '"', '=',
        ])
        || value.contains("**")
        || !value.contains(['*', '?'])
        || !safe_reads::verified_path_context(context.home_dir, context.cwd)
    {
        return None;
    }
    let (base, rest) = if let Some(rest) = value.strip_prefix("~/") {
        // `~` is the shell's HOME, so the expansion holds only while it is
        // the home this screen reads.
        if !context.shell_home_matches {
            return None;
        }
        (PathBuf::from(context.home_dir?), rest)
    } else if let Some((home, rest)) = context
        .home_dir
        .and_then(|home| below_home(value, home).map(|rest| (home, rest)))
    {
        // The same pattern spelled from the absolute home, which is how a
        // loop over `~/.nvm/versions/node/*` writes its header out. The words
        // from the root down to home are the home this screen already reads,
        // so they get the checks the `~/` spelling gives them and no others.
        (PathBuf::from(home), rest)
    } else if value.starts_with('/') && Path::new(value).is_absolute() {
        (PathBuf::from("/"), value.trim_start_matches('/'))
    } else {
        return None;
    };
    let components: Vec<&str> = rest.split('/').filter(|part| !part.is_empty()).collect();
    // The pattern stands for a version or similar entry in the middle of the
    // path, as in `~/.nvm/versions/node/*/bin`. A pattern as the last word
    // hands `ls` every entry of a directory, such as `.git/*` or a shared
    // temporary root, which may hold names created after this check.
    if components
        .last()
        .is_none_or(|last| !folders && last.contains(['*', '?']))
    {
        return None;
    }
    let home_owner = context.home_dir.and_then(home_owner);
    let mut current = vec![base];
    let mut expanded = false;
    let mut inspected_total = 0_usize;
    for (index, component) in components.iter().enumerate() {
        if *component == "." || *component == ".." {
            return None;
        }
        let listed = !folders && index + 1 == components.len();
        let mut next = Vec::new();
        for directory in &current {
            if !component.contains(['*', '?']) {
                // Another user could swap this word for a link, or rename it
                // and plant a replacement tree, in a directory they may write,
                // after this check. That holds for the literal prefix as well
                // as for the words below a matched entry.
                if another_user_may_write(directory, home_owner) {
                    return None;
                }
                let path = directory.join(component);
                match std::fs::symlink_metadata(&path) {
                    // Below a matched entry every word must be a real
                    // directory, never a link. The listed word may also be a
                    // regular file, whose typed-out listing is judged below.
                    Ok(metadata)
                        if expanded && !metadata.is_dir() && !(listed && metadata.is_file()) =>
                    {
                        return None
                    }
                    Ok(_) => next.push(path),
                    Err(_) => {}
                }
                continue;
            }
            expanded = true;
            if component.starts_with('.') {
                return None;
            }
            // Another local user could plant a link here between this check
            // and the shell's expansion.
            if another_user_may_write(directory, home_owner) {
                return None;
            }
            let pattern = component.to_ascii_lowercase();
            for (inspected, entry) in std::fs::read_dir(directory).ok()?.enumerate() {
                inspected_total += 1;
                if inspected >= MAX_ENTRIES || inspected_total > MAX_INSPECTED {
                    return None;
                }
                let name = entry.ok()?.file_name();
                let name = name.to_str().filter(|name| name.is_ascii())?;
                if !matches(pattern.as_bytes(), name.to_ascii_lowercase().as_bytes()) {
                    continue;
                }
                let path = directory.join(name);
                let file_type = std::fs::symlink_metadata(&path).ok()?.file_type();
                // A link could lead the rest of the path anywhere, such as
                // into a key folder.
                if file_type.is_symlink() {
                    return None;
                }
                // A word follows this component, so only a directory can
                // hold the rest of the path; the shell never expands a file.
                if !file_type.is_dir() {
                    continue;
                }
                // `dotglob` hands over a hidden directory the pattern matches.
                if name.starts_with('.') {
                    return None;
                }
                next.push(path);
            }
        }
        if next.len() > MAX_CANDIDATES {
            return None;
        }
        current = next;
    }
    if current.is_empty() || current.len() > MAX_MATCHES {
        return None;
    }
    current
        .into_iter()
        .map(|path| {
            // A Windows home starts with its drive, as in `C:\Users\me`; that
            // prefix names the volume and no entry the glob could reach.
            path.components()
                .all(|component| match component {
                    Component::RootDir | Component::Normal(_) => true,
                    Component::Prefix(prefix) => {
                        cfg!(windows) && matches!(prefix.kind(), std::path::Prefix::Disk(_))
                    }
                    _ => false,
                })
                .then(|| path.to_str().map(str::to_owned))
                .flatten()
        })
        .collect()
}

/// The part of `value` below the home directory `home`, when `value` spells
/// a path inside it from the root. Home itself is not below home.
fn below_home<'a>(value: &'a str, home: &str) -> Option<&'a str> {
    let home = home.trim_end_matches('/');
    (home.starts_with('/') && home.len() > 1)
        .then(|| value.strip_prefix(home)?.strip_prefix('/'))
        .flatten()
        .filter(|rest| !rest.is_empty())
}

/// The user that owns the home directory, whose directories only it writes.
#[cfg(unix)]
pub(super) fn home_owner(home: &str) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(home).ok().map(|metadata| metadata.uid())
}

#[cfg(not(unix))]
pub(super) fn home_owner(_home: &str) -> Option<u32> {
    None
}

/// Whether someone other than the home owner could change `directory`'s
/// entries between this check and the shell's expansion: anyone may write it,
/// its group may, or another user owns it. Root's directories are trusted, as
/// they are everywhere else. Without a known home owner nothing is trusted.
#[cfg(unix)]
pub(super) fn another_user_may_write(directory: &Path, home_owner: Option<u32>) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Some(owner) = home_owner else {
        return true;
    };
    std::fs::metadata(directory).ok().is_none_or(|metadata| {
        metadata.mode() & 0o022 != 0 || (metadata.uid() != 0 && metadata.uid() != owner)
    })
}

#[cfg(not(unix))]
pub(super) fn another_user_may_write(_directory: &Path, _home_owner: Option<u32>) -> bool {
    false
}

/// Whether someone other than the home owner could rename or replace an entry
/// of `directory` that the owner or root holds. A directory such as `/tmp`,
/// which root owns with its sticky bit set, lets anyone add an entry but no
/// one move another user's, so it holds the path to a directory below it as
/// firmly as a private directory does. The entries it may gain are no
/// concern of a path that only passes through it.
#[cfg(unix)]
pub(super) fn another_user_may_replace(directory: &Path, home_owner: Option<u32>) -> bool {
    use std::os::unix::fs::MetadataExt;
    another_user_may_write(directory, home_owner)
        && (home_owner.is_none()
            || !std::fs::metadata(directory)
                .is_ok_and(|metadata| metadata.uid() == 0 && metadata.mode() & 0o1000 != 0))
}

#[cfg(not(unix))]
pub(super) fn another_user_may_replace(_directory: &Path, _home_owner: Option<u32>) -> bool {
    false
}

/// Shell matching of `*` and `?` over ASCII bytes.
fn matches(pattern: &[u8], name: &[u8]) -> bool {
    let (mut p, mut n) = (0, 0);
    let (mut star, mut resume) = (None, 0);
    while n < name.len() {
        if p < pattern.len() && pattern[p] == b'*' {
            star = Some(p);
            resume = n;
            p += 1;
        } else if p < pattern.len() && (pattern[p] == b'?' || pattern[p] == name[n]) {
            p += 1;
            n += 1;
        } else if let Some(position) = star {
            p = position + 1;
            resume += 1;
            n = resume;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|byte| *byte == b'*')
}

#[cfg(test)]
mod tests {
    use super::matches;

    #[test]
    fn star_and_question_match_as_the_shell_does() {
        for (pattern, name) in [
            ("*", "v25.2.1"),
            ("v2?.*", "v25.2.1"),
            ("*posthog*", "posthog"),
            ("*", "*foo"),
            ("*foo", "*foo"),
            ("v*", "v*"),
        ] {
            assert!(
                matches(pattern.as_bytes(), name.as_bytes()),
                "{pattern} {name}"
            );
        }
        for (pattern, name) in [("v1*", "v25.2.1"), ("?", "ab"), ("*.sh", "run.py")] {
            assert!(
                !matches(pattern.as_bytes(), name.as_bytes()),
                "{pattern} {name}"
            );
        }
    }
}
