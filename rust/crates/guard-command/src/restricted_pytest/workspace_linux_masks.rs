//! The credential files a bubblewrap workspace hides: each one found by name
//! under a bound root, and the target of each credential-named link.

use super::{patterns, MAX_ENTRIES, MAX_MASKS};
use crate::restricted_pytest::profiles::workspace_profile::links::{
    linked_protected_aliases_observed, Observer,
};
use crate::restricted_pytest::workspace_fit::Bounds;
use regex::RegexSet;
use std::collections::BTreeMap;
use std::fs::FileType;
use std::path::{Path, PathBuf};

/// The most argument bytes one launch passes, counting each argument's
/// terminator and pointer. The kernel shares its limit, at least 2 MiB on
/// Linux, with the environment; half of it leaves the environment room.
pub(super) const ARGV_BUDGET: usize = 1024 * 1024;
pub(super) const TOO_LONG: &str =
    "The workspace sandbox needs more mounts than one launch can pass.";

/// Whether `argv` fits the launch budget. Each walk keeps its own masks
/// within budget, but many roots together can still pass the kernel's limit,
/// and a mask is never dropped to fit.
pub(super) fn fits(argv: &[String]) -> bool {
    let pointer = std::mem::size_of::<usize>();
    argv.iter()
        .map(|argument| argument.len() + 1 + pointer)
        .sum::<usize>()
        <= ARGV_BUDGET
}

/// What a directory the walk cannot enumerate does to the walk.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Unreadable {
    /// The workspace and the checkout it shares: a root Guard cannot read
    /// whole is one it cannot promise to hold the credentials of, and the
    /// launch is refused.
    Refuse,
    /// A granted dependency tree: the command is already authorized to run,
    /// so refusing here would trade the review the grant removes for an
    /// error. The directory is hidden whole instead, which withholds more
    /// than naming the files inside it would, never less.
    Hide,
}

/// `directory` hidden whole, in place of every mask and every unwalked
/// directory below it. A mask below it would otherwise be mounted onto a path
/// the empty directory does not hold, which fails the launch. False once the
/// masks pass their budget, which a hidden directory counts against as a
/// named credential does: each one is a mount of its own.
fn hide(directory: &Path, masks: &mut Vec<(PathBuf, bool)>, pending: &mut Vec<PathBuf>) -> bool {
    masks.retain(|(path, _)| !path.starts_with(directory));
    pending.retain(|path| !path.starts_with(directory));
    masks.push((directory.to_path_buf(), true));
    masks.len() <= MAX_MASKS
}

/// Add one mask unless a mask already covers it: many credential-named links
/// to one file need one mount, and only distinct mounts count against the
/// budget. A directory mask replaces every mask and unwalked directory below
/// it, since the empty directory mounted there hides them all, so the budget
/// counts the mounts the launch will make. Each link still counts toward the
/// entry budget.
fn add(
    masks: &mut Vec<(PathBuf, bool)>,
    pending: &mut Vec<PathBuf>,
    path: PathBuf,
    directory: bool,
) {
    let covered = masks
        .iter()
        .any(|(existing, hidden)| *existing == path || (*hidden && path.starts_with(existing)));
    if covered {
        return;
    }
    if directory {
        masks.retain(|(existing, _)| !existing.starts_with(&path));
        pending.retain(|existing| !existing.starts_with(&path));
    }
    masks.push((path, directory));
}

/// Whether a directory mask already hides `path` whole.
fn hidden(masks: &[(PathBuf, bool)], path: &Path) -> bool {
    masks
        .iter()
        .any(|(existing, directory)| *directory && path.starts_with(existing))
}

/// Mask what `path` names when it is a credential path, and say whether it was.
fn screen(
    credentials: &RegexSet,
    root: &Path,
    path: &Path,
    file_type: FileType,
    masks: &mut Vec<(PathBuf, bool)>,
    pending: &mut Vec<PathBuf>,
) -> bool {
    if !credentials.is_match(&path.to_string_lossy()) {
        return false;
    }
    if file_type.is_dir() || file_type.is_file() {
        add(masks, pending, path.to_path_buf(), file_type.is_dir());
    } else if file_type.is_symlink() {
        // A credential-named link reads through to its target, so the target
        // is what is hidden. A target outside this root is reachable in the
        // box only through another bound root, where it can be read by its own
        // name anyway.
        if let Some(target) = std::fs::canonicalize(path)
            .ok()
            .filter(|target| target.starts_with(root))
        {
            let directory = target.is_dir();
            if directory || target.is_file() {
                add(masks, pending, target, directory);
            }
        }
    }
    true
}

/// Credential files and directories already inside `root`. Each is hidden
/// behind an empty read-only mount, which also keeps it from being renamed or
/// deleted. A directory the walk cannot enumerate is handled as `unreadable`
/// says. `None` when `root` is too large to walk or holds too many.
pub(super) fn credential_masks(
    root: &Path,
    unreadable: Unreadable,
) -> Option<Vec<(PathBuf, bool)>> {
    credential_masks_within(root, unreadable, MAX_ENTRIES)
}

/// [`credential_masks`] reading at most `entries` directory entries.
pub(super) fn credential_masks_within(
    root: &Path,
    unreadable: Unreadable,
    entries: usize,
) -> Option<Vec<(PathBuf, bool)>> {
    let credentials = RegexSet::new(patterns()).ok()?;
    let mut masks: Vec<(PathBuf, bool)> = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    let mut visited = 0usize;
    let hides = |directory: &Path| unreadable == Unreadable::Hide && directory != root;
    while let Some(directory) = pending.pop() {
        if hidden(&masks, &directory) {
            continue;
        }
        let listing = match std::fs::read_dir(&directory) {
            Ok(listing) => listing,
            Err(_) if hides(&directory) => {
                if !hide(&directory, &mut masks, &mut pending) {
                    return None;
                }
                continue;
            }
            Err(_) => return None,
        };
        for entry in listing {
            visited += 1;
            if visited > entries {
                return None;
            }
            let named = entry.ok().and_then(|entry| {
                entry
                    .file_type()
                    .ok()
                    .map(|file_type| (entry.path(), file_type))
            });
            let Some((path, file_type)) = named else {
                if hides(&directory) {
                    if !hide(&directory, &mut masks, &mut pending) {
                        return None;
                    }
                    break;
                }
                return None;
            };
            if screen(
                &credentials,
                root,
                &path,
                file_type,
                &mut masks,
                &mut pending,
            ) {
                if masks.len() > MAX_MASKS {
                    return None;
                }
                // A link that hides the directory being listed, or one of its
                // ancestors, ends the listing: nothing more below it is
                // mounted, so counting it would only spend the entry budget.
                if hidden(&masks, &directory) {
                    break;
                }
            } else if file_type.is_dir() {
                pending.push(path);
            }
        }
    }
    masks.sort();
    Some(masks)
}

/// Masks found by the walks, settled for one launch: a Guard home inside the
/// workspace hidden whole, duplicates and masks inside a hidden directory
/// dropped. Returns the masks and the committed, secret-free documents they
/// named, which are bound read-only over themselves instead of hidden.
pub(super) fn settle(
    mut masks: Vec<(PathBuf, bool)>,
    workspace: &Path,
    guard_home: Option<&Path>,
) -> (Vec<(PathBuf, bool)>, Vec<PathBuf>) {
    // A Guard home inside the workspace is hidden whole; the overlay check
    // refuses any change under it.
    if let Some(guard_home) = guard_home
        .and_then(|guard_home| crate::contained_entry::guard_home_within(workspace, guard_home))
        .filter(|guard_home| guard_home.is_dir())
    {
        masks.retain(|(path, _)| !path.starts_with(&guard_home));
        masks.push((guard_home, true));
    }
    masks.sort();
    masks.dedup();
    // A mask inside a hidden directory has nothing to mount over.
    let hidden: Vec<PathBuf> = masks
        .iter()
        .filter(|(_, directory)| *directory)
        .map(|(path, _)| path.clone())
        .collect();
    masks.retain(|(path, _)| {
        !hidden
            .iter()
            .any(|directory| path != directory && path.starts_with(directory))
    });
    // A committed, secret-free document those patterns name, which the read
    // review already opens, is bound read-only over itself instead of being
    // hidden, so a recursive search can read it and nothing can write,
    // replace or rename it. Only a file the walk itself masked, outside every
    // hidden directory, is reopened.
    let documents: Vec<PathBuf> =
        crate::pretool::search_scope_tracked::sandbox_readable_documents(workspace)
            .into_iter()
            .filter(|document| {
                masks.contains(&(document.clone(), false))
                    && !masks
                        .iter()
                        .any(|(path, directory)| *directory && document.starts_with(path))
            })
            .collect();
    masks.retain(|(path, directory)| *directory || !documents.contains(path));
    (masks, documents)
}

/// The mounts for settled masks: an empty read-only directory over each
/// hidden directory, `/dev/null` over each hidden file, and each reopened
/// document bound read-only over itself.
pub(super) fn mount_argv(masks: Vec<(PathBuf, bool)>, documents: Vec<PathBuf>) -> Vec<String> {
    let mut argv = Vec::new();
    for (path, directory) in masks {
        let path = path.to_string_lossy().into_owned();
        if directory {
            argv.extend([
                "--tmpfs".to_owned(),
                path.clone(),
                "--remount-ro".to_owned(),
                path,
            ]);
        } else {
            argv.extend(["--ro-bind".to_owned(), "/dev/null".to_owned(), path]);
        }
    }
    for document in documents {
        let document = document.to_string_lossy().into_owned();
        argv.extend(["--ro-bind".to_owned(), document.clone(), document]);
    }
    argv
}

/// What the workspace's hard-link walk has told about one root's credentials.
#[derive(Default)]
struct Walked {
    masks: Vec<(PathBuf, bool)>,
    visited: usize,
    failed: bool,
    /// The last directory asked about, and whether a mask already hid it.
    listing: Option<(PathBuf, bool)>,
}

/// [`credential_masks`] with [`Unreadable::Refuse`], fed by the hard-link
/// search's walk instead of walking the same tree again. An unreadable
/// directory needs no case here: it refuses that walk.
pub(super) struct Collector<'a> {
    credentials: RegexSet,
    roots: &'a [&'a Path],
    entries: usize,
    found: BTreeMap<PathBuf, Walked>,
}

impl<'a> Collector<'a> {
    pub(super) fn new(roots: &'a [&'a Path], entries: usize) -> Option<Self> {
        Some(Self {
            credentials: RegexSet::new(patterns()).ok()?,
            roots,
            entries,
            found: BTreeMap::new(),
        })
    }

    /// The masks under `root`. A root the search did not walk under this
    /// spelling, or found empty, is walked here.
    pub(super) fn take(&mut self, root: &Path) -> Option<Vec<(PathBuf, bool)>> {
        let Some(walked) = self.found.remove(root) else {
            return credential_masks_within(root, Unreadable::Refuse, self.entries);
        };
        let mut masks = walked.masks;
        masks.sort();
        (!walked.failed).then_some(masks)
    }
}

impl Observer for Collector<'_> {
    fn restart(&mut self) {
        self.found.clear();
    }

    fn entry(&mut self, root: &Path, path: &Path, kind: FileType) {
        if !self.roots.contains(&root) {
            return;
        }
        let Some(directory) = path.parent() else {
            return;
        };
        if !self.found.contains_key(root) {
            self.found.insert(root.to_path_buf(), Walked::default());
        }
        let Some(walked) = self.found.get_mut(root) else {
            return;
        };
        if walked.failed {
            return;
        }
        if walked
            .listing
            .as_ref()
            .is_none_or(|(listed, _)| listed != directory)
        {
            let covered = hidden(&walked.masks, directory);
            walked.listing = Some((directory.to_path_buf(), covered));
        }
        // Below a hidden directory there is nothing to mask or to count.
        if walked.listing.as_ref().is_some_and(|(_, covered)| *covered) {
            return;
        }
        walked.visited += 1;
        if walked.visited > self.entries {
            walked.failed = true;
        } else if screen(
            &self.credentials,
            root,
            path,
            kind,
            &mut walked.masks,
            &mut Vec::new(),
        ) {
            walked.failed = walked.masks.len() > MAX_MASKS;
            walked.listing = None;
        }
    }
}

/// Whether the launch's search of `link_roots` finishes within `bounds`, with
/// every credential path under them listed and hidden.
pub(in crate::restricted_pytest) fn walk_fits(link_roots: &[&Path], bounds: Bounds) -> bool {
    Collector::new(link_roots, MAX_ENTRIES).is_some_and(|mut collector| {
        linked_protected_aliases_observed(link_roots, bounds, &mut collector).is_ok()
            && link_roots.iter().all(|root| collector.take(root).is_some())
    })
}

#[cfg(test)]
#[path = "workspace_linux_walk_tests.rs"]
mod walk_tests;
