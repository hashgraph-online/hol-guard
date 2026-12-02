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

use crate::pretool::{safe_reads, PathContext};
use std::path::{Component, Path, PathBuf};

/// Entries read from one directory while matching a component.
const MAX_ENTRIES: usize = 512;
/// Paths a pattern may expand to.
const MAX_MATCHES: usize = 32;

/// Whether `ls` of the glob `value`, with the option words in `arguments`,
/// lists only what the same `ls` of every path the glob matches lists.
pub(super) fn lists_like_its_matches(
    value: &str,
    arguments: &[String],
    context: PathContext<'_>,
) -> bool {
    let Some(matches) = expand(value, context) else {
        return false;
    };
    let typed: Vec<String> = arguments
        .iter()
        .filter(|argument| argument.starts_with('-') && argument.as_str() != "--")
        .cloned()
        .chain(matches)
        .collect();
    safe_reads::safe_listing_arguments(&typed, context)
}

/// The absolute paths `value` expands to, or `None` when the expansion is
/// not one this screen can bound.
fn expand(value: &str, context: PathContext<'_>) -> Option<Vec<String>> {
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
        .is_none_or(|last| last.contains(['*', '?']))
    {
        return None;
    }
    let mut current = vec![base];
    let mut expanded = false;
    for component in &components {
        if *component == "." || *component == ".." {
            return None;
        }
        let mut next = Vec::new();
        for directory in &current {
            if !component.contains(['*', '?']) {
                let path = directory.join(component);
                match std::fs::symlink_metadata(&path) {
                    // Below a matched entry every word, the listed one too,
                    // must be a real directory, never a link or a file.
                    Ok(metadata) if expanded && !metadata.is_dir() => return None,
                    Ok(_) => next.push(path),
                    Err(_) => {}
                }
                continue;
            }
            expanded = true;
            if component.starts_with('.') {
                return None;
            }
            let pattern = component.to_ascii_lowercase();
            for (inspected, entry) in std::fs::read_dir(directory).ok()?.enumerate() {
                if inspected >= MAX_ENTRIES {
                    return None;
                }
                let name = entry.ok()?.file_name();
                let name = name.to_str().filter(|name| name.is_ascii())?;
                if !matches(pattern.as_bytes(), name.to_ascii_lowercase().as_bytes()) {
                    continue;
                }
                // `dotglob` hands over a hidden name the pattern matches.
                if name.starts_with('.') {
                    return None;
                }
                let path = directory.join(name);
                // A matched entry must be a real directory: a link could lead
                // the rest of the path anywhere, such as into a key folder.
                if !std::fs::symlink_metadata(&path).ok()?.is_dir() {
                    return None;
                }
                next.push(path);
            }
        }
        if next.len() > MAX_MATCHES {
            return None;
        }
        current = next;
    }
    if current.is_empty() {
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
