//! `ls` and `du` operands that name one directory and a pattern for its last
//! component, below a listable, owner-controlled directory outside the home
//! root: `ls -d ~/work/*`, `du -sh /usr/local/*`.

/// Upper bound on the entries a leaf glob's directory may hold.
const MAX_LEAF_ENTRIES: usize = 4096;

/// Screen every leaf glob match below a listable, owner-controlled non-home directory.
pub(in crate::pretool) fn leaf_glob_operand(
    value: &str,
    context: super::super::PathContext<'_>,
) -> bool {
    leaf_glob_matches(value, context).is_some()
}

/// As [`leaf_glob_operand`], and the pattern matches at least one name now.
/// A pattern that matches nothing may vanish under `nullglob`, and a command
/// such as `du` then reads its working directory instead.
pub(in crate::pretool) fn matched_leaf_glob_operand(
    value: &str,
    context: super::super::PathContext<'_>,
) -> bool {
    leaf_glob_matches(value, context).is_some_and(|matched| matched > 0)
}

/// The number of names the leaf pattern matches, or `None` when any match or
/// the directory itself fails the listing screen.
///
/// A pattern ending in `/`, as in `ls -d ~/work/*/`, makes the shell keep only
/// the matches that are directories, so it lists a subset of what the same
/// pattern without the slash lists, and every match is screened the same way.
/// The slash also makes `ls -l` and `du` follow a matched link into the
/// directory it names, where the bare pattern would show the link itself, so
/// a link among the matches keeps the review.
fn leaf_glob_matches(value: &str, context: super::super::PathContext<'_>) -> Option<usize> {
    // Windows spells the home path with `\`, so there it is a separator.
    let separator = |c: char| c == '/' || (c == '\\' && cfg!(windows));
    let trimmed = value.trim_end_matches(separator);
    let directories_only = trimmed.len() < value.len();
    let value = trimmed;
    let (directory, pattern) = value.rsplit_once(separator)?;
    if directory.is_empty()
        || directory.contains(['*', '?', '[', ']'])
        || pattern.is_empty()
        || value.contains(['$', '`', '|', ';', '&', '<', '>', '\n', '\r', '\0'])
        || (value.contains('\\') && !cfg!(windows))
        || value.contains(['{', '}', '(', ')', '!'])
        // zsh extended globs can reach hidden names; `**` reaches unchecked nested paths.
        // Reject both rather than trusting the leaf-only proof.
        || pattern.contains(['#', '^', '~'])
        || pattern.contains("**")
        // The fixed directory and every wildcard match need screening.
        || super::super::sensitive_path_argument(value)
        || super::super::sensitive_read_path_argument(directory)
    {
        return None;
    }
    // A superset of every match. A pattern of only `*` and `?` is matched
    // as the shell matches it, without case, so `*pr7519*` is judged by the
    // names it can expand to and not by every sibling, such as a hidden
    // `.factory` beside it. That match is byte-wise, so a name that is not
    // ASCII uses a looser match that holds under any locale. A bracket class
    // uses the literal prefix and suffix around the wildcards.
    let lowered = pattern.to_ascii_lowercase();
    let prefix = &lowered[..lowered.find(['*', '?', '[']).unwrap_or(lowered.len())];
    let suffix = &lowered[lowered.rfind(['*', '?', ']']).map_or(0, |at| at + 1)..];
    let bracketed = pattern.contains(['[', ']']);
    let candidate = |name: &str| {
        if !bracketed && name.is_ascii() && pattern.is_ascii() {
            return super::safe_reads::wildcard_matches(pattern.as_bytes(), name.as_bytes());
        }
        if !bracketed {
            return super::safe_reads::wildcard_may_match(pattern, name);
        }
        let name = name.to_ascii_lowercase();
        name.len() >= prefix.len() + suffix.len()
            && name.starts_with(prefix)
            && name.ends_with(suffix)
    };
    // A shell matches `.` and `..` (the directory, its parent) only by a `.`-led pattern.
    if pattern.starts_with(['.', '[']) && (candidate(".") || candidate("..")) {
        return None;
    }
    let base = super::expanded_path(directory, context)?;
    let Ok(canonical_base) = std::fs::canonicalize(&base) else {
        return None;
    };
    if context
        .home_dir
        .is_some_and(|h| !std::fs::canonicalize(h).is_ok_and(|home| home != canonical_base))
    {
        return None;
    }
    // Shell expansion races are unsafe in world-writable directories.
    if super::super::listing_temporary::writable_by_anyone(&base) {
        return None;
    }
    if !super::safe_reads::safe_listing_arguments(&[directory.to_owned()], context)
        && !super::super::listing_temporary::temporary_glob_directory(&base, context)
    {
        return None;
    }
    let Ok(entries) = std::fs::read_dir(&base) else {
        return None;
    };
    let mut seen = 0_usize;
    let mut matched = 0_usize;
    for entry in entries {
        seen += 1;
        let name = entry
            .ok()
            .and_then(|entry| entry.file_name().into_string().ok())?;
        if seen > MAX_LEAF_ENTRIES {
            return None;
        }
        if !candidate(&name) {
            continue;
        }
        let path = base.join(&name);
        if directories_only {
            let link = std::fs::symlink_metadata(&path)
                .ok()?
                .file_type()
                .is_symlink();
            if link {
                return None;
            }
            if !std::fs::metadata(&path).is_ok_and(|metadata| metadata.is_dir()) {
                continue;
            }
        }
        let text = path.to_str()?;
        // Never a hidden directory (`.config`) or a key file (`server.pem`), as in `ls -R`.
        let listed = if std::fs::metadata(&path).is_ok_and(|metadata| metadata.is_dir()) {
            !name.starts_with('.')
                && super::safe_reads::safe_listing_arguments(&[text.to_owned()], context)
        } else {
            !super::super::sensitive_read_path_argument(text)
                && !super::search::key_file_name(&name)
                && std::fs::canonicalize(&path).is_ok_and(|canonical| {
                    canonical
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|name| !super::search::key_file_name(name))
                        && super::super::read_paths::resolved_location_allowed(
                            &canonical,
                            context.home_dir,
                            context.cwd,
                            false,
                        )
                })
        };
        if !listed {
            return None;
        }
        if super::safe_reads::wildcard_sure_match(pattern, &name) {
            matched += 1;
        }
    }
    Some(matched)
}
