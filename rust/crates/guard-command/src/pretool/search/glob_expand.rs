//! Shell glob expansion for read operands, done here component by component.
//!
//! `glob_scope` decides where expansion starts and how strictly it matches.
//! The literal prefix and every literal component must be plain: no `..`
//! after the prefix, no hidden name other than benign project metadata, and
//! no links between the screening root and any match.
#[path = "glob_scope.rs"]
pub(super) mod glob_scope;

use super::{
    hidden_allowed, ReadContext, HAZARDS, MAX_GLOB_ENTRIES, MAX_GLOB_MATCHES, MAX_WALK_DEPTH,
    MAX_WALK_ENTRIES, SECRET_EXTENSIONS,
};
use crate::pretool::search::{glob_class::unmodeled_bracket_class, glob_matches};
use std::path::{Path, PathBuf};

const GLOB_CHARACTERS: [char; 3] = ['*', '?', '['];

/// Expand a glob. `None` when any step is ambiguous: dot components, `..`,
/// links to directories, an absolute or `~` prefix outside a repository below
/// home, or too many matches. Matching nothing is an empty list, not `None`.
///
/// A component made only of `*` (such as `**`) is expanded as the union of
/// what shells do with it: zero or more nested directories with `globstar`,
/// and a single `*` without it. A wildcard before the last component only
/// descends into directories, as the shell does.
pub(super) fn expand_glob_matches(value: &str, context: ReadContext<'_>) -> Option<Vec<PathBuf>> {
    expand(value, context, Mode::SHELL, Screen::Contents)
}

/// [`expand_glob_matches`] under the strict superset model, so an empty list
/// proves that no shell option can make the pattern match anything.
pub(super) fn expand_glob_matches_strict(
    value: &str,
    context: ReadContext<'_>,
) -> Option<Vec<PathBuf>> {
    expand(value, context, Mode::STRICT, Screen::Contents)
}

/// True when even [`expand_glob_matches`] folds case for `value`, as for a
/// hidden or `../` scope, so its list can name what a shell does not match.
pub(super) fn shell_list_folds_case(value: &str, context: ReadContext<'_>) -> bool {
    glob_scope::glob_base(value, context).is_none_or(|scope| scope.strict)
}

/// [`expand_glob_matches_strict`] for a command that prints matched names and
/// never their contents. A last component led by a literal `.` then stands for
/// hidden names `ls -a` already prints, so an empty result also proves that
/// `ls .eslintrc*` probes for an optional file that is not there.
pub(super) fn expand_glob_matches_strict_listing(
    value: &str,
    context: ReadContext<'_>,
) -> Option<Vec<PathBuf>> {
    expand(value, context, Mode::STRICT, Screen::Names)
}

/// [`expand_glob_matches`] with the strict model's case folding but without
/// its refusal of a bracket class, for a caller that has already screened the
/// class itself. An empty list then also covers `nocaseglob`, under which
/// `app/[slug]` would match a directory named `S`.
pub(super) fn expand_glob_matches_folded(
    value: &str,
    context: ReadContext<'_>,
) -> Option<Vec<PathBuf>> {
    expand(value, context, Mode::FOLDED, Screen::Contents)
}

/// [`expand_glob_matches`] for a command that prints the matched names and
/// never their contents, such as `ls` or `echo`.
///
/// A listing of the directory itself already prints every name it holds, and
/// a literal operand naming one of those files is listed the same way, so
/// `ls docs/*.md` must not lose that proof because one match is called
/// `credential-rotation-runbook.md`. Only the credential-shaped name steps
/// aside. The screens that answer for a stored secret rather than for the
/// shape of a name still apply: the sensitive families, the secret
/// extensions that mark a match as a key container, the links between the
/// screening root and the match, and where the resolved path is allowed to
/// be.
pub(super) fn expand_glob_matches_listing(
    value: &str,
    context: ReadContext<'_>,
) -> Option<Vec<PathBuf>> {
    expand(value, context, Mode::SHELL, Screen::Names)
}

/// How a content-search glob was proven.
pub(super) enum GlobSearch {
    /// Every match, each screened.
    Matches(Vec<PathBuf>),
    /// The expansion stopped at its match or entry cap. The literal
    /// directory it expands below holds every match and no link, so a walk
    /// of that directory proves what the shell could hand the search.
    Capped(PathBuf),
    /// As [`GlobSearch::Capped`], with every file of the directory that its
    /// last and only pattern can name. The search opens nothing else there.
    /// Each entry is a regular file, never a link, directly in the directory.
    Entries(PathBuf, Vec<PathBuf>),
    /// The glob reached something unsafe or ambiguous.
    Refused,
}

/// [`expand_glob_matches`] for a content search, falling back to the
/// literal directory only when the expansion ran out of room. Every other
/// refusal, such as a link, a non-UTF-8 name or `..`, stays a refusal.
pub(super) fn expand_glob_search(value: &str, context: ReadContext<'_>) -> GlobSearch {
    let mut capped = false;
    match expand_bounded(value, context, Mode::SHELL, Screen::Contents, &mut capped) {
        Some(matches) => GlobSearch::Matches(matches),
        None if capped => match search_glob_directory(value, context) {
            Some((directory, Some(last))) => match named_entries(&directory, &last) {
                Some(entries) => GlobSearch::Entries(directory, entries),
                None => GlobSearch::Capped(directory),
            },
            Some((directory, None)) => GlobSearch::Capped(directory),
            None => GlobSearch::Refused,
        },
        None => GlobSearch::Refused,
    }
}

/// Every file in `directory` that `pattern` can name under any shell option,
/// hidden (`dotglob`) or in either case (`nocaseglob`). `None` for a name
/// that is not ASCII, where `?` means a byte or a character by locale, for
/// more entries than an expansion lists, for no match, and for a matched
/// directory or link, whose name (`credentials/`) only the full walk keeps.
fn named_entries(directory: &Path, pattern: &str) -> Option<Vec<PathBuf>> {
    let folded = pattern.to_ascii_lowercase();
    let mut entries = Vec::new();
    for (inspected, entry) in std::fs::read_dir(directory).ok()?.enumerate() {
        if inspected >= MAX_GLOB_ENTRIES {
            return None;
        }
        let entry = entry.ok()?;
        let name = entry.file_name();
        let name = name.to_str().filter(|name| name.is_ascii())?;
        if glob_matches(pattern.as_bytes(), name.as_bytes())
            || glob_matches(folded.as_bytes(), name.to_ascii_lowercase().as_bytes())
        {
            entry.file_type().ok()?.is_file().then_some(())?;
            entries.push(directory.join(name));
        }
    }
    (!entries.is_empty()).then_some(entries)
}

/// The literal directory a content-search glob expands below, with the
/// pattern when it is the last component and the only one. Every match of
/// `dir/*.ts` or `dir/**/*.ts` lies inside `dir`, whichever shell options
/// pick them, unless a component steps out of it.
///
/// Every component is checked, not only those before the first wildcard: a
/// `..` or a dot-leading component anywhere refuses, since `src/*/../..`
/// leaves the directory and `.*` can expand to `..`. A sibling-repository
/// scope refuses, since its base is the parent of every repository. A link
/// anywhere below the directory refuses as well: the walk that proves a
/// recursive search skips links, but the shell hands a matching link to the
/// search as an operand, and the search follows it.
pub(super) fn search_glob_directory(
    value: &str,
    context: ReadContext<'_>,
) -> Option<(PathBuf, Option<String>)> {
    let scope = glob_scope::glob_base(value, context)?;
    if scope.siblings {
        return None;
    }
    let components: Vec<&str> = scope
        .pattern
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    if components
        .iter()
        .any(|component| component.starts_with('.'))
    {
        return None;
    }
    let literal = components
        .iter()
        .take_while(|component| !component.contains(GLOB_CHARACTERS))
        .count();
    if literal == components.len() {
        return None;
    }
    let mut directory = scope.base.clone();
    directory.extend(&components[..literal]);
    if !screened_match(&directory, &scope.root, context, Screen::Contents)? {
        return None;
    }
    no_links_below(&directory)?;
    // Only the walk of the whole directory answers for `**`, which reaches
    // every depth under `globstar`, and for a pattern beyond `*` and `?` over
    // plain names: a class such as `[[:alpha:]]`, an escape, an extglob.
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"*?._-".contains(&byte);
    let last = (literal + 1 == components.len()).then(|| components[literal].to_owned());
    let last = last.filter(|last| !last.contains("**") && last.bytes().all(plain));
    Some((directory, last))
}

/// `Some` when nothing below `directory`, hidden names included, is a link,
/// within the walk's depth and entry bounds.
fn no_links_below(directory: &Path) -> Option<()> {
    let mut pending = vec![(directory.to_path_buf(), 0_usize)];
    let mut inspected = 0_usize;
    while let Some((path, depth)) = pending.pop() {
        if depth > MAX_WALK_DEPTH {
            return None;
        }
        for entry in std::fs::read_dir(&path).ok()? {
            inspected += 1;
            if inspected > MAX_WALK_ENTRIES {
                return None;
            }
            let entry = entry.ok()?;
            let kind = entry.file_type().ok()?;
            if kind.is_symlink() {
                return None;
            }
            if kind.is_dir() {
                pending.push((entry.path(), depth + 1));
            }
        }
    }
    Some(())
}

/// What the command does with a match: read its bytes, or print its name.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Screen {
    /// The match may be opened, so a credential-shaped name keeps its
    /// review.
    Contents,
    /// Only the name is printed, which a listing of the parent directory
    /// prints anyway.
    Names,
}

/// How closely a component has to match the name of an entry.
#[derive(Clone, Copy)]
struct Mode {
    /// Match ASCII names regardless of case, as `nocaseglob` does.
    fold_case: bool,
    /// Refuse a class or `**`, whose match depends on options this matcher
    /// does not model.
    refuse_ambiguous: bool,
}

impl Mode {
    const SHELL: Self = Self {
        fold_case: false,
        refuse_ambiguous: false,
    };
    const STRICT: Self = Self {
        fold_case: true,
        refuse_ambiguous: true,
    };
    const FOLDED: Self = Self {
        fold_case: true,
        refuse_ambiguous: false,
    };
}

fn expand(
    value: &str,
    context: ReadContext<'_>,
    mode: Mode,
    screen: Screen,
) -> Option<Vec<PathBuf>> {
    expand_bounded(value, context, mode, screen, &mut false)
}

/// [`expand`], setting `capped` when it stops only because the pattern
/// matched or listed more than it screens one at a time.
fn expand_bounded(
    value: &str,
    context: ReadContext<'_>,
    mode: Mode,
    screen: Screen,
    capped: &mut bool,
) -> Option<Vec<PathBuf>> {
    if value.is_empty()
        || value.len() > 4096
        || value.contains(HAZARDS)
        || value.contains(['{', '}', '#', '^', '(', ')'])
        || value.starts_with('-')
        || !crate::pretool::safe_reads::verified_path_context(context.home_dir, context.cwd)
    {
        return None;
    }
    let scope = glob_scope::glob_base(value, context)?;
    let mode = if scope.strict { Mode::STRICT } else { mode };
    let components: Vec<&str> = scope
        .pattern
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    // A pattern ending in `/` or `/.` matches only directories, as `src/*/`
    // does in the shell, so its last component descends like an inner one.
    let directories_only = super::glob_search_cleared::directories_only(scope.pattern);
    let mut current = vec![scope.base.clone()];
    let mut inspected = 0_usize;
    for (index, component) in components.iter().enumerate() {
        let last = index + 1 == components.len();
        let is_pattern = component.contains(GLOB_CHARACTERS);
        let keeps_files = last && !directories_only;
        // `ls -a` already prints every hidden name a directory holds, so a
        // listing narrowed by a dot-leading pattern prints a subset of what
        // the bare listing prints. Only the last component earns that, and
        // only where the expansion cannot stand for `.` or `..`, which the
        // shell adds to a pattern such as `.*` and which would print another
        // directory's entries.
        let hidden_listing = is_pattern
            && last
            && screen == Screen::Names
            && component.starts_with('.')
            && !glob_matches(component.as_bytes(), b".")
            && !glob_matches(component.as_bytes(), b"..");
        if *component == ".."
            || (component.starts_with('.')
                && !hidden_listing
                && (is_pattern || !hidden_allowed(component)))
            || (is_pattern && unmodeled_bracket_class(component.as_bytes()))
            || (mode.refuse_ambiguous
                && is_pattern
                && (component.contains('[') || component.contains("**")))
        {
            return None;
        }
        let mut next = Vec::new();
        for directory in &current {
            if !is_pattern {
                // The shell keeps only literal continuations that exist.
                let path = directory.join(component);
                let exists = std::fs::symlink_metadata(&path).is_ok();
                if (keeps_files && exists) || traversable(&path)? {
                    next.push(path);
                }
                continue;
            }
            if !keeps_files && component.len() > 1 && component.bytes().all(|byte| byte == b'*') {
                nested_directories(directory, &mut next, &mut inspected, capped)?;
                continue;
            }
            for entry in std::fs::read_dir(directory).ok()? {
                inspected += 1;
                if inspected > MAX_GLOB_ENTRIES {
                    *capped = true;
                    return None;
                }
                let name = entry.ok()?.file_name();
                let name = name.to_str()?;
                if !component_matches(component, name, mode.fold_case, hidden_listing)? {
                    continue;
                }
                let path = directory.join(name);
                if keeps_files || traversable(&path)? {
                    next.push(path);
                }
            }
        }
        if next.len() > MAX_GLOB_MATCHES {
            *capped = true;
            return None;
        }
        current = next;
    }
    let mut matches = Vec::new();
    for path in current {
        let sibling =
            !scope.siblings || glob_scope::in_sibling_repository(&path, &scope.root, context)?;
        if !sibling || !screened_match(&path, &scope.root, context, screen)? {
            return None;
        }
        matches.push(path);
    }
    Some(matches)
}

/// Whether one directory entry matches one pattern component. A hidden entry
/// matches only where the pattern itself leads with a literal `.` and the
/// caller has established that the match is printed by name. Folding case
/// matches ASCII names the way `nocaseglob` does and refuses (`None`) a hidden
/// entry the pattern could match under `dotglob` or a non-ASCII name, where
/// `?` means a byte or a character depending on the locale.
fn component_matches(component: &str, name: &str, fold_case: bool, hidden: bool) -> Option<bool> {
    if !fold_case {
        return Some(
            (hidden || !name.starts_with('.'))
                && glob_matches(component.as_bytes(), name.as_bytes()),
        );
    }
    if !name.is_ascii() {
        return None;
    }
    let matched = glob_matches(
        component.to_ascii_lowercase().as_bytes(),
        name.to_ascii_lowercase().as_bytes(),
    );
    if matched && name.starts_with('.') && !hidden {
        return None;
    }
    Some(matched)
}

/// Every match is a regular file or a real directory reached through real
/// directories, and clears the sensitive-path and credential-name screens.
/// Credential names are judged below `root`, so the screen covers the literal
/// prefix of a repository glob as well as the expanded part.
fn screened_match(
    path: &Path,
    root: &Path,
    context: ReadContext<'_>,
    screen: Screen,
) -> Option<bool> {
    let metadata = std::fs::symlink_metadata(path).ok()?;
    if !(metadata.is_dir() || metadata.is_file()) {
        return None;
    }
    // Each intermediate component must be a real directory, never a link.
    let mut ancestor = path.parent();
    while let Some(parent) = ancestor.filter(|parent| parent.starts_with(root) && *parent != root) {
        if !std::fs::symlink_metadata(parent).ok()?.is_dir() {
            return None;
        }
        ancestor = parent.parent();
    }
    let relative = path.strip_prefix(root).ok()?;
    let secret_extension = metadata.is_file()
        && path
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| {
                SECRET_EXTENSIONS.contains(&extension.to_ascii_lowercase().as_str())
            });
    let canonical = std::fs::canonicalize(path).ok()?;
    // `ls` prints a regular file's name and metadata, never its bytes, so a
    // match that is a file the read screen turns down is admitted by the
    // directory holding it, exactly as the same name spelled literally is
    // admitted as a listing operand. That is what keeps
    // `ls .deploy-production.lock*` and `ls .deploy-production.lock`
    // answering alike, while a match the read screen already admits keeps
    // answering through it, so a file below a directory the parent screen
    // turns down is unaffected. A directory match is listed itself, which
    // prints names the parent listing does not, so it keeps the read
    // screen.
    let located = crate::pretool::read_paths::resolved_path_allowed(
        &canonical,
        context.home_dir,
        context.cwd,
    ) || (screen == Screen::Names
        && metadata.is_file()
        && canonical.parent().is_some_and(|parent| {
            crate::pretool::read_paths::resolved_path_allowed_for_operation(
                parent,
                context.home_dir,
                context.cwd,
                false,
                true,
            )
        }));
    Some(
        guard_secure_fs::sensitive_path_family(path).is_none()
            && (screen == Screen::Names || !guard_secure_fs::credential_named_path(relative))
            && !secret_extension
            && located,
    )
}

/// Whether the shell continues below this path: `Some(true)` for a real
/// directory, `Some(false)` for anything it skips, `None` for a link to a
/// directory, which a shell without `globstar` would follow.
fn traversable(path: &Path) -> Option<bool> {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return Some(false);
    };
    if metadata.file_type().is_symlink() {
        return std::fs::metadata(path)
            .map_or(Some(false), |target| (!target.is_dir()).then_some(false));
    }
    Some(metadata.is_dir())
}

/// `directory` and every non-hidden real directory below it.
fn nested_directories(
    directory: &Path,
    found: &mut Vec<PathBuf>,
    inspected: &mut usize,
    capped: &mut bool,
) -> Option<()> {
    let mut pending = vec![(directory.to_path_buf(), 0_usize)];
    while let Some((path, depth)) = pending.pop() {
        if depth > MAX_WALK_DEPTH {
            return None;
        }
        if found.len() >= MAX_GLOB_MATCHES {
            *capped = true;
            return None;
        }
        for entry in std::fs::read_dir(&path).ok()? {
            *inspected += 1;
            if *inspected > MAX_GLOB_ENTRIES {
                *capped = true;
                return None;
            }
            let entry = entry.ok()?;
            let name = entry.file_name();
            if name.to_str()?.starts_with('.') {
                continue;
            }
            let child = entry.path();
            if traversable(&child)? {
                pending.push((child, depth + 1));
            }
        }
        found.push(path);
    }
    Some(())
}
