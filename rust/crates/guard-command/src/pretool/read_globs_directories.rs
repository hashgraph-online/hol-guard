//! Globs with wildcard directories outside the harness homes.
//!
//! `head -5 crates/*/Cargo.toml` reads one manifest per crate, and a Next.js
//! app keeps a dynamic route in a directory of its own, so a session reads
//! `app/api/claims/*/start/route.ts` to see all of them. The shell expands
//! each component before the reader starts, so this proof walks the same
//! components over the real tree and admits the word only when every name it
//! can produce clears the literal read proof, exactly as the last-component
//! model in the parent does.
//!
//! The literal directory before the first wildcard is the root of the walk.
//! It must be a bounded directory read, or a directory below a hidden home
//! entry that a name-only listing may print (`ls ~/.nvm/versions/node`), so
//! `~/.nvm/versions/node/*/lib/node_modules/npm/package.json` walks from the
//! version directory as `ls` would list it. Its components may be hidden, as
//! in `~/.nvm/versions/node/v25.2.1/lib/node_modules/*/package.json`: every
//! word the walk produces still has to clear the literal read proof, which
//! owns the rules for dot directories below home (credential stores, a tool's
//! own configuration, the harness homes), so the glob reads exactly what the
//! same reads written out one by one would. A credential store refuses its
//! listing as well, so a walk never starts inside one. Wildcard components
//! follow the parent's model: only `*` and `?`, ASCII case ignored, a non-ASCII entry
//! the pattern could match under some locale screened as a match, and a
//! hidden entry a pattern would match sends the read to review. A component
//! with another word after it only continues through a directory, so a
//! regular file there, hidden or not, is skipped rather than refused. A
//! matched directory name is checked like a
//! matched file name: a glob character in it would re-expand the word when it
//! passes through an unquoted `$f`, so it keeps the review too, and a space
//! splits the word into fields that must each read on their own. The one
//! exception is a bracketed route directory such as `[id]` matched by a bare
//! `*`, see `bracket_directory`.

use std::path::PathBuf;

/// The words the shell passes on for `value`, a glob with at least one
/// wildcard directory, when every one of them is a bounded, non-sensitive
/// regular file; `None` otherwise, including when nothing matches.
pub(super) fn directory_glob_matches(
    value: &str,
    context: super::super::super::PathContext<'_>,
) -> Option<Vec<String>> {
    let components: Vec<&str> = value.split('/').collect();
    let first_wildcard = components
        .iter()
        .position(|component| component.contains(['*', '?']))?;
    if first_wildcard + 1 >= components.len()
        || !components[first_wildcard..]
            .iter()
            .all(|component| super::plain_component(component))
        || !components[..first_wildcard]
            .iter()
            .enumerate()
            .all(|(index, component)| root_component(index, component))
        || !super::super::verified_path_context(context.home_dir, context.cwd)
    {
        return None;
    }
    // `C:` alone names the drive's current directory, not its root, so the
    // walk needs a literal directory under the drive before a wildcard.
    if first_wildcard < 2 && drive(components[0]) {
        return None;
    }
    let bare = first_wildcard == 0;
    let root = match components[..first_wildcard].join("/") {
        // `/*/x` walks the filesystem root.
        root if root.is_empty() && !bare => "/".to_owned(),
        root if root.is_empty() => ".".to_owned(),
        root => root,
    };
    if !super::super::bounded_read_target(&root, context.home_dir, context.cwd, true)
        && !listed_hidden_home_root(&root, context)
    {
        return None;
    }
    let prefix = |word: &str, name: &str| match (bare, word) {
        (true, "") => name.to_owned(),
        (false, "/") => format!("/{name}"),
        _ => format!("{word}/{name}"),
    };
    let start = if bare { String::new() } else { root.clone() };
    let mut level: Vec<(String, PathBuf)> = vec![(start, super::directory_path(&root, context)?)];
    let mut inspected = 0;
    let rest = &components[first_wildcard..];
    for (index, component) in rest.iter().enumerate() {
        let last = index + 1 == rest.len();
        let mut next = Vec::new();
        for (word, path) in &level {
            if !last && !component.contains(['*', '?']) {
                let candidate = path.join(component);
                if candidate.is_dir() {
                    next.push((prefix(word, component), candidate));
                }
                continue;
            }
            let entries = match std::fs::read_dir(path) {
                Ok(entries) => entries,
                // A file or dangling link has nothing below it for the shell
                // to expand either; an unreadable directory stays unproven.
                Err(_) if !path.is_dir() => continue,
                Err(_) => return None,
            };
            for entry in entries {
                inspected += 1;
                if inspected > super::MAX_ENTRIES {
                    return None;
                }
                let name = entry.ok()?.file_name();
                let name = name.to_str()?;
                if !super::may_name(component, name) {
                    continue;
                }
                // A word follows this component, so the shell continues only
                // through a directory, or a link that may lead to one:
                // `*/notes.md` never expands through a file named `.seen`.
                if !last
                    && std::fs::symlink_metadata(path.join(name)).is_ok_and(|metadata| {
                        !metadata.is_dir() && !metadata.file_type().is_symlink()
                    })
                {
                    continue;
                }
                if name.starts_with('.')
                    || name.contains(['*', '?', '\\'])
                    || (name.contains(['[', ']']) && !bracket_directory(component, last))
                    || next.len() >= super::MAX_MATCHES
                {
                    return None;
                }
                next.push((prefix(word, name), path.join(name)));
            }
        }
        level = next;
    }
    if level.is_empty() {
        return None;
    }
    level
        .into_iter()
        .map(|(word, path)| {
            let (Some((_, name)), Some(base)) = (word.rsplit_once('/'), path.parent()) else {
                return None;
            };
            // A bare word starts with the first matched directory, so a
            // directory named `-n` or `FS=x` would reach the reader as an
            // option or an `awk` assignment. One named `~` is opened in the
            // working directory, since the shell never tilde-expands a match,
            // but the read proof would resolve it under the home directory.
            (!(bare && (word.starts_with(['-', '~']) || word.contains('=')))
                && super::readable_name(name, base)
                && literal_read(&word, context)
                && super::split_fields_readable(&word, context))
            .then_some(word)
        })
        .collect()
}

/// A walk root below a hidden home folder that a name-only listing may print,
/// such as `~/.nvm/versions/node`. The hidden folder itself is no root: a
/// wildcard right below `~/.config` ranges over every tool's settings. The
/// Claude Code and Codex homes are no root either; their globs take the
/// harness note proof.
fn listed_hidden_home_root(root: &str, context: super::super::super::PathContext<'_>) -> bool {
    // `~` is the shell's HOME, so the root is the folder checked here only
    // while that is the home this proof reads.
    if root.starts_with('~') && !context.shell_home_matches {
        return false;
    }
    let (Some(home), Some(path)) = (context.home_dir, super::directory_path(root, context)) else {
        return false;
    };
    let (Ok(home), Ok(path)) = (std::fs::canonicalize(home), std::fs::canonicalize(path)) else {
        return false;
    };
    let Ok(below) = path.strip_prefix(&home) else {
        return false;
    };
    let mut components = below.components().map(|part| part.as_os_str().to_str());
    let (Some(Some(first)), Some(Some(_))) = (components.next(), components.next()) else {
        return false;
    };
    first.starts_with('.')
        && !crate::pretool::read_paths::harness_notes::HARNESS_HOMES.contains(&first)
        && crate::pretool::read_paths::home_hidden_directory(root, context.home_dir, context.cwd)
}

/// A Next.js route keeps a dynamic segment in a directory such as `[id]`.
/// The shell passes an expanded word on without expanding it again, so a
/// reader opens that directory by name. An unquoted `$f` would expand the
/// name once more, but only to entries of the same directory, and a bare `*`
/// component has already walked every one of them under the same rules. A
/// narrower pattern has not, so there the name keeps its review.
fn bracket_directory(component: &str, last: bool) -> bool {
    component == "*" && !last
}

/// The literal read proof for the expanded word; a word holding a bracketed
/// directory is read by that literal spelling.
fn literal_read(word: &str, context: super::super::super::PathContext<'_>) -> bool {
    if word.contains(['[', ']']) {
        crate::pretool::read_paths::bounded_literal_bracket_target(
            word,
            context.home_dir,
            context.cwd,
            false,
        )
    } else {
        super::super::bounded_read_target(word, context.home_dir, context.cwd, false)
    }
}

/// A literal component of the walk's root: the leading empty component of an
/// absolute path, a leading `~` or `.`, the drive of a Windows path, or a
/// plain name, which may be hidden. `..` never qualifies, since its rest is
/// not a plain name.
fn root_component(index: usize, component: &str) -> bool {
    (index == 0
        && (component.is_empty() || component == "~" || component == "." || drive(component)))
        || (!component.contains(['*', '?'])
            && super::plain_component(component.strip_prefix('.').unwrap_or(component)))
}

/// A drive such as `C:` opening a Windows path. A `~/` there expands to the
/// home's drive spelling (`C:/Users/dev/.nvm/.../*/package.json`), and every
/// word the walk produces still clears the literal read proof. Only Windows
/// reads `C:` as a drive; elsewhere it is a relative directory name and the
/// review stays.
fn drive(component: &str) -> bool {
    let bytes = component.as_bytes();
    cfg!(windows) && bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}
