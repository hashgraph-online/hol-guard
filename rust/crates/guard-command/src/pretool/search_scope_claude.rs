//! The Claude `Grep` tool's directory search.

use super::super::search_pattern_clearance::PatternClearance;
use super::super::search_scope_filter::SearchFilter;
use super::super::search_scope_walk::{
    walk_listing_scope, walk_scope_cleared, walk_scope_with, Ignores,
};
use super::{claude_grep_input, unfiltered_directory_scope_proven, verified_directory_root};
use serde_json::Value;
use std::path::Path;
use std::time::{Duration, Instant};

/// True when a bounded `Glob`/`glob` call returns only names under a verified
/// directory where no sensitive file the pattern can select is reachable,
/// or under a directory inside the workspace, where a name is no more than
/// `find .` or Oh My Pi's `glob` would print. Reading a sensitive file it
/// names stays gated. The pattern must stay inside that directory: relative,
/// no `..` and no escapes; an `{a,b}` alternation is proven per alternative.
pub(super) fn bounded_glob_scope_proven(
    payload: &Value,
    expected_tool: &str,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    let Some(root) = payload.as_object() else {
        return false;
    };
    if root.get("tool_name").and_then(Value::as_str) != Some(expected_tool)
        || ["toolInput", "tool_args", "arguments", "input", "parameters"]
            .iter()
            .any(|key| root.contains_key(*key))
    {
        return false;
    }
    let Some(input) = root.get("tool_input").and_then(Value::as_object) else {
        return false;
    };
    if input
        .keys()
        .any(|key| !matches!(key.as_str(), "pattern" | "path"))
    {
        return false;
    }
    let Some(pattern) = input.get("pattern").and_then(Value::as_str) else {
        return false;
    };
    // `{a,b}` lists what `a` and `b` list together, so each alternative must
    // pass the whole proof on its own. A group without a comma is literal
    // text to some hosts, and nested or escaped groups keep their review.
    if pattern.contains(['{', '}']) {
        return pattern.contains(',')
            && brace_groups_have_alternatives(pattern)
            && crate::pretool::glob_brace_alternatives::brace_expansions(pattern).is_some_and(
                |expansions| {
                    expansions.iter().all(|expansion| {
                        !expansion.contains(['{', '}'])
                            && bounded_glob_scope_proven(
                                &with_pattern(payload, expansion),
                                expected_tool,
                                home_dir,
                                cwd,
                            )
                    })
                },
            );
    }
    // A `(group)` segment, such as a route group, is literal text to one
    // matcher and a pattern group to another. Either way it matches inside
    // the folder above it, so the literal folders before it or the whole
    // tree may prove the call, but the names it selects may not.
    let grouped = pattern.contains(['(', ')']);
    if pattern.is_empty()
        || pattern.len() > 1024
        || pattern.starts_with(['/', '~', '\\'])
        || pattern.contains(['\0', '\n', '\r', '$', '`', '\\', '{', '}', '!'])
        || pattern.split('/').any(|part| part == "..")
        || pattern.as_bytes().get(1) == Some(&b':')
    {
        return false;
    }
    let target = match input.get("path") {
        None => ".",
        Some(Value::String(path)) if !path.is_empty() => path.as_str(),
        Some(_) => return false,
    };
    if let Some(prefix) = literal_directory_prefix(pattern) {
        let narrowed = if target == "." {
            prefix.to_owned()
        } else {
            format!("{}/{prefix}", target.trim_end_matches('/'))
        };
        if unfiltered_directory_scope_proven(&narrowed, home_dir, cwd) {
            return true;
        }
    }
    (!grouped && selected_names_proven(pattern, target, home_dir, cwd))
        || unfiltered_directory_scope_proven(target, home_dir, cwd)
        || super::omp_glob_scope_proven(target, home_dir, cwd, false)
}

/// Whether every `{...}` group in `pattern` holds a `,`, so it is an
/// alternation to every host rather than literal braces to some.
fn brace_groups_have_alternatives(pattern: &str) -> bool {
    pattern.split('{').skip(1).all(|group| {
        group
            .split_once('}')
            .is_some_and(|(inside, _)| inside.contains(','))
    })
}

/// `payload` with its tool input's `pattern` replaced by `pattern`.
fn with_pattern(payload: &Value, pattern: &str) -> Value {
    let mut payload = payload.clone();
    if let Some(input) = payload.get_mut("tool_input").and_then(Value::as_object_mut) {
        input.insert("pattern".to_owned(), Value::String(pattern.to_owned()));
    }
    payload
}

/// True when no sensitive file below `target` is one `pattern` selects. The
/// tool prints names only, and only the names its pattern matches, so a
/// credential file elsewhere in the tree is never shown. A pattern the
/// filter cannot model leaves the whole-tree walk to decide.
fn selected_names_proven(
    pattern: &str,
    target: &str,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    let Some(filter) = SearchFilter::from_glob_tool(pattern) else {
        return false;
    };
    match super::listing_root(target, home_dir, cwd) {
        // The listing walk holds selected sensitive names; the names walk
        // refuses a directory link that would list entries outside the root
        // unless that directory's own tree is proven clean.
        Some(root) => {
            let walks = std::cell::Cell::new(0_usize);
            // One clock for every linked package, so eight large ones cannot
            // spend the evaluation between them. It starts at the first
            // linked package, so the project's own walk does not spend it.
            let stop = std::cell::OnceCell::new();
            let linked = |link: &Path, target: &Path| {
                package_link(link)
                    && {
                        walks.set(walks.get() + 1);
                        walks.get() <= MAX_LINKED_DIRECTORY_WALKS
                    }
                    && linked_directory_names_proven(
                        target,
                        home_dir,
                        *stop.get_or_init(|| Instant::now() + LINKED_DIRECTORY_BUDGET),
                    )
                    || super::super::search_scope_cache_tag::borrowed_dependencies(
                        link, target, home_dir,
                    )
            };
            walk_listing_scope(&root, &filter, home_dir, None).is_ok()
                && walk_scope_with(
                    &root,
                    &filter,
                    Ignores::None,
                    true,
                    &linked,
                    home_dir,
                    &mut None,
                    None,
                )
                .is_ok()
        }
        None => super::absent_search_root(target, home_dir, cwd),
    }
}

/// Directory links outside the root one names-only listing may prove.
const MAX_LINKED_DIRECTORY_WALKS: usize = 8;
/// Wall clock all of one listing's linked-package walks may spend together.
const LINKED_DIRECTORY_BUDGET: Duration = Duration::from_millis(100);

/// Whether `link` is where a package manager leaves a linked package:
/// `node_modules/<package>` or `node_modules/@scope/<package>`. Any other
/// directory link out of the root keeps the listing on review.
fn package_link(link: &Path) -> bool {
    let parent = link.parent();
    let scoped = parent
        .and_then(Path::file_name)
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with('@') && name.len() > 1);
    let modules = if scoped {
        parent.and_then(Path::parent)
    } else {
        parent
    };
    modules
        .and_then(Path::file_name)
        .is_some_and(|name| name == "node_modules")
}

/// Whether a directory a link leads to, outside the walked root, adds only
/// harmless names to a listing that follows the link.
///
/// `npm link`, `pnpm link` and workspace tools leave
/// `node_modules/<package>` pointing at a package checked out elsewhere in
/// the home directory. A host that follows the link lists that package's
/// files under the link's name, so the listing is no more than a listing of
/// the package itself: it is admitted when no sensitive name is reachable
/// anywhere in that tree, whatever the pattern selects, and no further link
/// leads out of it. The target must hold a `package.json`, as every linked
/// package does. The home directory, any directory holding it, and a
/// target whose own name is sensitive are never proven this way.
fn linked_directory_names_proven(target: &Path, home_dir: Option<&str>, stop: Instant) -> bool {
    let Some(home) = home_dir.and_then(|home| std::fs::canonicalize(home).ok()) else {
        return false;
    };
    if !target.join("package.json").is_file()
        || home.starts_with(target)
        || !target.starts_with(&home)
        || guard_secure_fs::sensitive_path_family(target).is_some()
        || guard_secure_fs::credential_named_path(target)
    {
        return false;
    }
    let stop = Some(stop);
    SearchFilter::from_input(&serde_json::Map::new()).is_some_and(|filter| {
        walk_listing_scope(target, &filter, home_dir, stop).is_ok()
            && walk_scope_with(
                target,
                &filter,
                Ignores::None,
                true,
                &|_, _| false,
                home_dir,
                &mut None,
                stop,
            )
            .is_ok()
    })
}

/// An Oh My Pi `glob` selector below its fixed `directory` lists only the
/// names the rest of the selector matches, so it is proven the same way as
/// a `Glob` pattern under that directory.
pub(in crate::pretool) fn glob_selector_names_proven(
    selector: &str,
    directory: &str,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    // The folder ends only at a path boundary: `.` names the working
    // directory, so `.env*` keeps its leading dot.
    let rest = if directory == "." {
        selector.strip_prefix("./").unwrap_or(selector)
    } else {
        let Some(rest) = selector.strip_prefix(directory) else {
            return false;
        };
        if !(directory.ends_with('/') || rest.is_empty() || rest.starts_with('/')) {
            return false;
        }
        rest
    };
    let rest = rest.trim_start_matches('/');
    !directory.is_empty()
        && !rest.is_empty()
        && selected_names_proven(rest, directory, home_dir, cwd)
}

/// Leading literal non-hidden directory segments of a relative glob pattern
/// (leaving at least one trailing pattern segment), e.g. `src/ui` from
/// `src/ui/**/*.tsx`. Hidden segments (starting with `.`) stay un-narrowed.
fn literal_directory_prefix(pattern: &str) -> Option<&str> {
    let mut end = 0usize;
    let mut parts = pattern.split('/').peekable();
    while let Some(part) = parts.next() {
        // Leave at least one trailing segment for the file/glob itself.
        if parts.peek().is_none() {
            break;
        }
        if part.is_empty()
            || part.starts_with('.')
            || part.contains(['*', '?', '[', ']', '{', '}', '(', ')', '\\'])
        {
            break;
        }
        end = if end == 0 {
            part.len()
        } else {
            end + 1 + part.len()
        };
    }
    (end > 0).then(|| &pattern[..end])
}

pub(in crate::pretool) fn claude_glob_scope_proven(
    payload: &Value,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    bounded_glob_scope_proven(payload, "Glob", home_dir, cwd)
}

/// Every path ripgrep may match a path-shaped `glob` against for an entry
/// below each of `roots`. Claude Code hands ripgrep an absolute search path
/// and does not say which directory ripgrep runs in, so the match base is
/// any ancestor of the root, which strips that much of the path, or none,
/// which leaves the whole path with or without its leading `/`. `None` when
/// a root cannot be read as plain names.
fn match_base_readings<'a>(
    roots: impl IntoIterator<Item = Option<&'a Path>>,
) -> Option<Vec<String>> {
    let mut readings = vec![String::new()];
    for root in roots.into_iter().flatten() {
        let names = root
            .components()
            .filter(|component| !matches!(component, std::path::Component::CurDir))
            .map(|component| match component {
                std::path::Component::RootDir => Some(None),
                std::path::Component::Normal(name) => name.to_str().map(Some),
                _ => None,
            })
            .collect::<Option<Vec<Option<&str>>>>()?
            .into_iter()
            .flatten()
            .collect::<Vec<&str>>();
        if names.contains(&"..") {
            return None;
        }
        for start in 0..names.len() {
            readings.push(names[start..].join("/"));
        }
        readings.push(format!("/{}", names.join("/")));
    }
    readings.sort();
    readings.dedup();
    Some(readings)
}

/// True when a Claude `Grep` directory search cannot reach a sensitive file.
/// A single-file target returns false so the existing file-read proof decides.
pub(in crate::pretool) fn claude_grep_directory_scope_proven(
    payload: &Value,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    let Some(input) = claude_grep_input(payload) else {
        return false;
    };
    let target = match input.get("path") {
        None => ".",
        Some(Value::String(path)) if !path.is_empty() => path.as_str(),
        Some(_) => return false,
    };
    let Some(root) = verified_directory_root(target, home_dir, cwd)
        .or_else(|| crate::pretool::search::committed_hidden_search_root(target, home_dir, cwd))
    else {
        return SearchFilter::from_input(input).is_some_and(|filter| {
            super::absent_search_root(target, home_dir, cwd)
                // Claude does not expand `~`, so that spelling names no note.
                || (!target.starts_with('~')
                    && super::note_tree_proven(target, Some(&filter), home_dir, cwd))
        });
    };
    let typed = Path::new(target);
    let typed = if typed.is_absolute() {
        Some(typed.to_path_buf())
    } else {
        cwd.map(|cwd| Path::new(cwd).join(typed))
    };
    let bases = match_base_readings([typed.as_deref(), Some(root.as_path())]);
    let Some(filter) = SearchFilter::from_input_with_bases(input, bases) else {
        return false;
    };
    // Claude prints only matching lines and the names of matching files, so
    // a sensitive file a plain pattern provably cannot match adds nothing.
    // Its ripgrep stops at a file's first NUL byte unless `multiline` makes
    // it read the whole file.
    let multiline = input
        .get("multiline")
        .is_some_and(|value| value != &Value::Bool(false));
    let clearance = input
        .get("pattern")
        .and_then(Value::as_str)
        .and_then(PatternClearance::new)
        .map(|clearance| {
            if multiline {
                clearance
            } else {
                clearance.stopping_at_binary()
            }
        });
    !crate::pretool::read_paths::inside_agent_state_tree(&root, home_dir)
        && walk_scope_cleared(
            &root,
            &filter,
            Ignores::Ripgrep,
            clearance.as_ref(),
            home_dir,
            &mut None,
        )
        .is_ok()
}

#[cfg(test)]
#[path = "qoder_git_and_glob_tests.rs"]
mod qoder_git_and_glob_tests;

#[cfg(test)]
#[path = "linked_package_glob_tests.rs"]
mod linked_package_glob_tests;

#[cfg(test)]
#[path = "search_scope_claude_dot_tests.rs"]
mod dot_tests;

#[cfg(test)]
#[path = "program_folder_grep_tests.rs"]
mod program_folder_grep_tests;

#[cfg(test)]
#[path = "metadata_root_grep_tests.rs"]
mod metadata_root_grep_tests;

#[cfg(test)]
#[path = "listing_root_follows_grep_tests.rs"]
mod listing_root_follows_grep_tests;

#[cfg(test)]
#[path = "skill_tree_search_tests.rs"]
mod skill_tree_search_tests;

#[cfg(test)]
#[path = "grep_path_shaped_glob_tests.rs"]
mod grep_path_shaped_glob_tests;

#[cfg(test)]
#[path = "glob_brace_alternatives_tests.rs"]
mod glob_brace_alternatives_tests;

#[cfg(test)]
#[path = "committed_hidden_root_grep_tests.rs"]
mod committed_hidden_root_grep_tests;

#[cfg(test)]
#[path = "glob_route_group_tests.rs"]
mod glob_route_group_tests;
