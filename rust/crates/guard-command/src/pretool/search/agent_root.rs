//! Names-only listings of the Oh My Pi agent-state root (`ls ~/.agent`,
//! `ls -R ~/.agent`, `find ${HOME}/.agent -name SKILL.md`).
//!
//! `ls` prints names and metadata, never file contents, and Oh My Pi's own
//! glob tool already lists these trees. The operand must resolve exactly to
//! `<home>/.agent` with no link anywhere on the way, and a recursive listing
//! must still clear the bounded metadata walk, so hidden, credential-named,
//! key-container and linked descendants keep asking. Content readers never
//! use this allowance: `grep -r` over the root could reach agent-state files
//! that direct reads deny.
use super::tree::{expanded_operand, walk, HAZARDS};
use super::ReadContext;
use std::path::{Path, PathBuf};

mod link_hops;
use link_hops::one_direct_link;

pub(in crate::pretool) fn agent_root_listing(
    value: &str,
    context: ReadContext<'_>,
    recursive: bool,
) -> bool {
    // `$HOME` and `${HOME}` name the same directory a leading `~` does. The
    // parser drops quotes, so `'$HOME/.agent'` reaches here too, where the
    // shell leaves the name alone; that literal path must not exist.
    let spelled;
    let value = match ["${HOME}", "$HOME"]
        .iter()
        .find_map(|name| value.strip_prefix(name))
        .filter(|rest| rest.is_empty() || rest.starts_with('/'))
    {
        Some(rest) => {
            let literal = context
                .cwd
                .is_none_or(|cwd| std::fs::symlink_metadata(Path::new(cwd).join(value)).is_ok());
            if literal {
                return false;
            }
            spelled = format!("~{rest}");
            spelled.as_str()
        }
        None => value,
    };
    if value.is_empty()
        || value.len() > 4096
        || value.starts_with('-')
        || value.contains(|c: char| HAZARDS.contains(&c) && !windows_separator(c))
        || value.contains(['*', '?', '[', ']', '{', '}'])
        || value.split(['/', '\\']).any(|part| part == "..")
        || !super::super::safe_reads::verified_path_context(context.home_dir, context.cwd)
    {
        return false;
    }
    let Some(home) = context
        .home_dir
        .and_then(|home| std::fs::canonicalize(home).ok())
    else {
        return false;
    };
    let Some(root) = expanded_operand(value, context) else {
        return false;
    };
    // A linked `.agent` resolves elsewhere and fails the equality; the walk
    // itself never follows links below the root.
    let agent = home.join(".agent");
    std::fs::symlink_metadata(&agent).is_ok_and(|metadata| metadata.is_dir())
        && std::fs::canonicalize(&root).is_ok_and(|canonical| canonical == agent)
        && (!recursive || walk(agent, &[], &[], false, false))
}

/// The operand names a skill root, and that root is a link to the home
/// directory or an ancestor. [`skill_listing_root`] already rejects it; a
/// bounded directory read must reject it too, or `find` allows the listing.
pub(in crate::pretool) fn skill_link_resolves_over_home(
    value: &str,
    context: ReadContext<'_>,
) -> bool {
    if value.is_empty()
        || value.len() > 4096
        || value.starts_with('-')
        || value.contains(HAZARDS)
        || value.contains(['*', '?', '[', ']', '{', '}'])
    {
        return false;
    }
    let Some(raw_home) = context.home_dir else {
        return false;
    };
    let Some(home) = std::fs::canonicalize(raw_home).ok() else {
        return false;
    };
    let Some(expanded) = expanded_operand(value, context) else {
        return false;
    };
    let Some(canonical) = std::fs::canonicalize(&expanded).ok() else {
        return false;
    };
    // Only a target that holds the home directory can be a skill link over
    // it, so a spelling the fold below cannot follow is refused exactly then.
    let holds_home = home.starts_with(&canonical);
    // The kernel walks `..` physically. Fold the spelling against the
    // canonical cwd so `../../.claude/skills/<link>` still names the skill
    // root. Only a leading run of `..` folds exactly: a later one, or one
    // behind a rooted or `~` spelling, could step back out of a symlinked
    // directory the lexical fold cannot see, so that spelling is treated as
    // naming the skill root. `/tmp/org/..` lists a directory below no home.
    let mut parts = value.split('/').skip_while(|part| *part == "..");
    let spelled = if parts.any(|part| part == "..") {
        return holds_home;
    } else if value.split('/').any(|part| part == "..") {
        let cwd = expanded_operand(".", context).and_then(|cwd| std::fs::canonicalize(cwd).ok());
        match cwd {
            Some(cwd) if !value.starts_with('~') && !Path::new(value).has_root() => {
                fold_parents(&cwd.join(value))
            }
            _ => return holds_home,
        }
    } else {
        expanded
    };
    super::super::read_paths::skill_link_resolves_over_home(
        &spelled,
        &canonical,
        &home,
        std::path::Path::new(raw_home),
    )
}

/// Drop each `..` with the component before it, without touching the disk.
fn fold_parents(path: &Path) -> std::path::PathBuf {
    let mut folded = std::path::PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::ParentDir => {
                folded.pop();
            }
            component => folded.push(component),
        }
    }
    folded
}

/// A user skill directory, `~/.agents`, the `skills` tree of any tool's own
/// home directory, or the matching tree a checkout carries itself, named for
/// a listing that prints names only (`ls` without recursion, `find` without
/// actions). Agents look up skill scripts this way; the operand must clear
/// the same word screens as the `.agent` root and resolve to a directory the
/// skill rules admit.
///
/// `recursive` says the lister descends. The rules below screen the operand's
/// own components: a hidden folder or a credential store named as the root is
/// refused. A descending lister prints those same names from inside the tree,
/// so a project's own tree must clear the bounded metadata walk as well,
/// exactly as `ls -R` of the `.agent` root does. `find` prints every hidden
/// entry it reaches, so it asks for the walk whatever depth its expression
/// bounds; `ls` without `-R` prints no hidden name and descends nowhere, so
/// it does not.
///
/// The home trees keep the listing they had. Their roots are fixed locations
/// that hold skill material by construction, and a skill directory carrying
/// an ordinary hidden folder — a `.cache`, a `.venv` — is the common case
/// there; the walk refuses a hidden descendant on its name alone, which would
/// send those listings to review. A hidden folder a *home* tree reaches is a
/// pre-existing gap in what that listing prints, worth closing with a screen
/// that reads the names it finds rather than refusing every hidden one.
pub(in crate::pretool) fn skill_listing_root(
    value: &str,
    context: ReadContext<'_>,
    recursive: bool,
) -> bool {
    if value.is_empty()
        || value.len() > 4096
        || value.starts_with('-')
        || value.contains(HAZARDS)
        || value.contains(['*', '?', '[', ']', '{', '}'])
        || value.split('/').any(|part| part == "..")
        || !super::super::safe_reads::verified_path_context(context.home_dir, context.cwd)
    {
        return false;
    }
    expanded_operand(value, context)
        .and_then(|root| std::fs::canonicalize(root).ok())
        .is_some_and(|canonical| {
            guard_secure_fs::sensitive_path_family(&canonical).is_none()
                && !guard_secure_fs::credential_named_path(&canonical)
                && (super::super::read_paths::agent_skill_listing_directory(
                    &canonical,
                    context.home_dir,
                ) || home_tool_skill_tree(&canonical, context.home_dir)
                    || (project_skill_tree(&canonical, context)
                        && (!recursive || walk(canonical, &[], &[], false, false))))
        })
}

/// A skill tree named as the root of a content search or names-only glob.
///
/// `~/.agents/skills`, `~/.<tool>/skills` and the tree a checkout carries are
/// hidden by their own path, so the bounded read refuses them as a search
/// root, though a direct read of each skill document is admitted. The search
/// walk still screens every file it reaches.
///
/// A home tree admits a direct read only of skill documents and the scripts
/// they name, so every file below the root must be one of those, with no
/// link and no hidden name on the way: a search never prints a file its own
/// direct read would ask about. A checkout's tree is read by the project
/// rules, which the search walk already applies.
pub(in crate::pretool) fn skill_tree_search_root(
    target: &str,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    let context = super::super::PathContext {
        home_dir,
        cwd,
        ..Default::default()
    };
    // `$HOME` expands to home here, but the search joins it to the working
    // folder, so the walk would start somewhere this check never looked.
    if target.contains('$') || !skill_listing_root(target, context, true) {
        return false;
    }
    let Some(root) =
        expanded_operand(target, context).and_then(|root| std::fs::canonicalize(root).ok())
    else {
        return false;
    };
    // A session started in the home folder, or above it, would take the home
    // skill trees for its own checkout's and skip the skill-only check.
    let session_holds_home = cwd
        .zip(home_dir)
        .and_then(|(cwd, home)| {
            Some((
                std::fs::canonicalize(cwd).ok()?,
                std::fs::canonicalize(home).ok()?,
            ))
        })
        .is_none_or(|(cwd, home)| home.starts_with(cwd));
    (!session_holds_home && project_skill_tree(&root, context)) || {
        let mut budget = MAX_SKILL_TREE_ENTRIES;
        holds_only_skill_files(&root, home_dir, 0, &mut budget)
    }
}

/// Whether a search root's spelling passes through a link a search may not
/// follow. One link is followed: a skill folder in a tool's home `skills`
/// tree that links into another such tree, see [`linked_home_skill_root`].
pub(in crate::pretool) fn unadmitted_link(candidate: &Path, home_dir: Option<&str>) -> bool {
    guard_secure_fs::contains_symlink_component(candidate)
        && !linked_home_skill_root(candidate, home_dir)
}

/// A skill folder `~/.<tool>/skills/<name>` that is a link into another home
/// skill tree, such as `~/.claude/skills/<name>` pointing at
/// `~/.agents/skills/<name>`. Skill installers write one such link per
/// harness, so an agent searching its own skill reaches the shared copy
/// through it, and a direct read of each document there is already admitted.
///
/// The spelling must name the folder below a `skills` tree of a tool's home
/// folder, with no link above that tree, and every folder from the tool's
/// home down to the link, and from the home folder down to the folder it
/// resolves to, must be one only its owner may change, so nobody else can
/// move the link or its target between this check and the search. The
/// resolved folder must itself be a home skill tree that holds only skill documents
/// and the scripts they name. A link that lands anywhere else, including a
/// checkout's own tree or the home folder, still asks.
fn linked_home_skill_root(candidate: &Path, home_dir: Option<&str>) -> bool {
    let mut budget = MAX_SKILL_TREE_ENTRIES;
    linked_home_skill_folder(candidate, home_dir)
        .is_some_and(|canonical| holds_only_skill_files(&canonical, home_dir, 0, &mut budget))
}

/// The folder such a link resolves to, by everything above but what the
/// folder holds. A caller that proves each file it opens needs no more.
pub(in crate::pretool) fn linked_home_skill_folder(
    candidate: &Path,
    home_dir: Option<&str>,
) -> Option<PathBuf> {
    let raw_home = home_dir?;
    let home = std::fs::canonicalize(raw_home).ok()?;
    let (base, relative) = [home.as_path(), Path::new(raw_home)]
        .into_iter()
        .find_map(|base| Some((base, candidate.strip_prefix(base).ok()?)))?;
    let parts = relative
        .components()
        .map(|component| match component {
            std::path::Component::Normal(part) => part.to_str(),
            _ => None,
        })
        .collect::<Option<Vec<&str>>>()?;
    if parts.len() < 3
        || !parts[0].starts_with('.')
        || parts[1] != "skills"
        || parts[2..].iter().any(|part| part.starts_with('.'))
        || guard_secure_fs::contains_symlink_component(&base.join(parts[0]).join("skills"))
    {
        return None;
    }
    // The home folder itself first: whoever may change it may rename the
    // tool home below it, whatever that folder's own mode says.
    if !owner_only_folder(&home, &home)
        || !owner_only_chain(base, &parts, &home)
        || !one_direct_link(base, &parts, [home.as_path(), Path::new(raw_home)])
    {
        return None;
    }
    let canonical = std::fs::canonicalize(candidate).ok()?;
    // The folders the link resolves through are checked the same way, so no
    // one else can swap the target for another folder after this check.
    let target_parts = canonical.strip_prefix(&home).ok().and_then(|relative| {
        relative
            .components()
            .map(|component| match component {
                std::path::Component::Normal(part) => part.to_str(),
                _ => None,
            })
            .collect::<Option<Vec<&str>>>()
    })?;
    let admitted = canonical.is_dir()
        && owner_only_chain(&home, &target_parts, &home)
        && !home.starts_with(&canonical)
        && home_tool_skill_tree(&canonical, home_dir);
    admitted.then_some(canonical)
}

/// Every folder from `base` down through `parts`, the last one included, is
/// one only the home folder's owner may change.
fn owner_only_chain(base: &Path, parts: &[&str], home: &Path) -> bool {
    let mut folder = base.to_path_buf();
    !parts.is_empty()
        && parts.iter().all(|part| {
            folder.push(part);
            owner_only_folder(&folder, home)
        })
}

/// A folder, or the folder a link names, that the home folder's owner owns
/// and no one else may write; a link must belong to that owner as well.
#[cfg(unix)]
fn owner_only_folder(folder: &Path, home: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Some(owner) = std::fs::metadata(home).ok().map(|home| home.uid()) else {
        return false;
    };
    std::fs::metadata(folder).is_ok_and(|metadata| {
        metadata.is_dir() && metadata.uid() == owner && metadata.mode() & 0o022 == 0
    }) && std::fs::symlink_metadata(folder).is_ok_and(|entry| entry.uid() == owner)
}

/// Windows keeps no Unix mode bits; a linked skill folder there still asks.
#[cfg(not(unix))]
fn owner_only_folder(_folder: &Path, _home: &Path) -> bool {
    false
}

/// The owner-only folder check shared with the tool-folder read route.
pub(in crate::pretool) fn owner_only_home_folder(folder: &Path, home: &Path) -> bool {
    owner_only_folder(folder, home)
}

/// Entries one home skill-tree check may inspect before it gives up.
const MAX_SKILL_TREE_ENTRIES: usize = 4096;

fn holds_only_skill_files(
    folder: &Path,
    home_dir: Option<&str>,
    depth: usize,
    budget: &mut usize,
) -> bool {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return false;
    };
    depth < 16
        && entries.into_iter().all(|entry| {
            let Ok(entry) = entry else {
                return false;
            };
            let Some(left) = budget.checked_sub(1) else {
                return false;
            };
            *budget = left;
            let path = entry.path();
            match std::fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.is_dir() => {
                    holds_only_skill_files(&path, home_dir, depth + 1, budget)
                }
                Ok(metadata) if metadata.is_file() => {
                    super::super::read_paths::agent_skill_document(&path, home_dir)
                        || super::super::read_paths::agent_skill_script(&path, home_dir)
                }
                _ => false,
            }
        })
}

/// The `skills` tree a checkout carries itself.
///
/// A project ships `.agents/skills`, `.claude/skills` or `.codex/skills`
/// beside its code, and an agent looks its own skills up there exactly as it
/// does in the home tree. A plain listing of the session folder already
/// prints these names, so `ls .agents` was admitted while
/// `find .agents -type f -print` was not, and the walk that reads the
/// project's skills had to ask. Both print names and never contents, so the
/// same shape answers for both: the directory rules the project listing
/// allowance already carries, plus the credential-store screen the home tree
/// keeps. Each document below the tree still keeps its own read proof.
fn project_skill_tree(canonical: &Path, context: ReadContext<'_>) -> bool {
    let Some(session) = context.cwd.and_then(|cwd| std::fs::canonicalize(cwd).ok()) else {
        return false;
    };
    if !super::super::read_paths::project_skill_listing_directory(canonical, &session) {
        return false;
    }
    let Ok(relative) = canonical.strip_prefix(&session) else {
        return false;
    };
    let lowered: Vec<String> = relative
        .components()
        .filter_map(|component| match component {
            std::path::Component::Normal(part) => part.to_str(),
            _ => None,
        })
        .map(|part| part.to_ascii_lowercase())
        .collect();
    !crate::credential_store_names::names_hold_credential_store(&lowered)
}

/// A `skills` tree below a tool's own home directory.
///
/// Every harness keeps user skills at `~/.<tool>/skills`, and the named roots
/// above are the handful that were written down first. The next harness's
/// tree is the same shape and prints the same thing — skill folders and the
/// documents inside them — so it is recognised by that shape rather than by
/// its name, and an agent looking up its own skills does not have to be using
/// a harness someone remembered. Only names are printed: a document below the
/// tree keeps its own read proof, which this never grants.
///
/// The screens the named roots carry are kept. `canonical` is resolved, so a
/// linked `skills` that lands anywhere other than a `.<tool>/skills` of this
/// home fails the shape. Components below `skills` must be visible, because a
/// hidden one is private state of the skill rather than part of the tree, and
/// no component may name a credential store.
fn home_tool_skill_tree(canonical: &Path, home_dir: Option<&str>) -> bool {
    let Some(home) = home_dir.and_then(|home| std::fs::canonicalize(home).ok()) else {
        return false;
    };
    let Ok(relative) = canonical.strip_prefix(&home) else {
        return false;
    };
    let Some(parts) = relative
        .components()
        .map(|component| match component {
            std::path::Component::Normal(part) => part.to_str(),
            _ => None,
        })
        .collect::<Option<Vec<&str>>>()
    else {
        return false;
    };
    let lowered: Vec<String> = parts.iter().map(|part| part.to_ascii_lowercase()).collect();
    parts.len() >= 2
        && parts[0].starts_with('.')
        && parts[1] == "skills"
        && parts[2..].iter().all(|part| !part.starts_with('.'))
        && !crate::credential_store_names::names_hold_credential_store(&lowered)
}

/// Windows spells the home path with `\`, so there it is a separator; the
/// canonical equality in `agent_root_listing` still pins the operand to `<home>/.agent`.
fn windows_separator(c: char) -> bool {
    cfg!(windows) && c == '\\'
}
