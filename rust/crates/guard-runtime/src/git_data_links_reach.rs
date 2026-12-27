//! The check around a pytest box, which never refuses a run for the size of
//! its workspace. A folder the search does not reach is written down, so a
//! repository that was there all along is not taken for one the run made.

use std::collections::HashSet;
use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::quarantine::Quarantine;
use super::record::{Folder, Link, Record};
use super::walk::{self, Budget};
use super::{shown, startup, Unchecked};

// The launcher asks for each step in one request of nine seconds.
const FOLDERS: (usize, Duration) = (600_000, Duration::from_secs(3));
const LINKS: (usize, Duration) = (600_000, Duration::from_secs(2));
/// For what earlier runs left, before a pytest box starts.
pub(super) const EARLIER: (usize, Duration) = (600_000, Duration::from_secs(1));
const KNOWN_AFTER: (usize, Duration) = (1_200_000, Duration::from_secs(2));
const NEW_AFTER: (usize, Duration) = (1_200_000, Duration::from_secs(4));
/// More than this and the note names the top folder of each instead.
const MAX_MISSED: usize = 4_096;
const NAMED: usize = 5;

/// What was there before the run.
#[derive(Default)]
pub(super) struct Before {
    pub(super) folders: Vec<Folder>,
    pub(super) links: Vec<Link>,
    /// Folders not searched to the end.
    pub(super) missed: Vec<Vec<u8>>,
    /// Seconds since 1970, a little before the search began.
    pub(super) started: u64,
}

/// What the check after a run came to.
pub(super) struct Settled {
    pub(super) notes: Vec<String>,
    /// Whether time and entries were enough for all of it.
    pub(super) finished: bool,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// For a box whose run is refused when anything in Git's data is not known.
pub(super) fn before_or_none(roots: &[PathBuf]) -> Result<Before, Unchecked> {
    let mut budget = Budget::new(super::LAUNCH);
    let mut there = Before::default();
    for root in roots {
        for folder in walk::git_folders(root, &mut budget, false)? {
            let Some(found) = walk::links(&folder, &mut budget, false)? else {
                continue;
            };
            there.folders.push(Folder {
                path: folder.into_os_string().into_vec(),
                dev: found.dev,
                ino: found.ino,
            });
            there.links.extend(found.links.into_iter().map(|link| Link {
                dev: link.dev,
                ino: link.ino,
                at: link.at,
            }));
        }
    }
    Ok(there)
}

pub(super) fn before(roots: &[PathBuf]) -> Before {
    before_within(roots, FOLDERS, LINKS)
}

pub(super) fn before_within(
    roots: &[PathBuf],
    folders: (usize, Duration),
    links: (usize, Duration),
) -> Before {
    let mut found = Before {
        started: now().saturating_sub(1),
        ..Before::default()
    };
    let mut missed = walk::Missed::default();
    let mut budget = Budget::new(folders);
    let there: Vec<PathBuf> = roots
        .iter()
        .flat_map(|root| walk::git_folders_reached(root, &mut budget, false, &mut missed))
        .collect();
    let mut budget = Budget::new(links);
    for folder in there {
        let listed = match walk::links(&folder, &mut budget, false) {
            Ok(Some(listed)) => listed,
            Ok(None) => continue,
            Err(_) => {
                // Still a repository that was there, whose links are not known.
                if let Some((dev, ino)) = walk::identity(&folder) {
                    found.folders.push(Folder {
                        path: folder.as_os_str().as_bytes().to_vec(),
                        dev,
                        ino,
                    });
                }
                missed.folders.insert(folder);
                continue;
            }
        };
        // One without a `HEAD` is no repository yet, so what it holds after
        // the run is judged as new, unless its owner already keeps hooks there.
        let unborn = folder.join("HEAD").symlink_metadata().is_err()
            && matches!(startup::starts_a_program(&folder, &mut budget), Ok(false));
        if !unborn {
            found.folders.push(Folder {
                path: folder.into_os_string().into_vec(),
                dev: listed.dev,
                ino: listed.ino,
            });
        }
        found
            .links
            .extend(listed.links.into_iter().map(|link| Link {
                dev: link.dev,
                ino: link.ino,
                at: link.at,
            }));
    }
    let mut missed: HashSet<PathBuf> = missed.folders;
    if missed.len() > MAX_MISSED {
        missed = missed.iter().map(|path| top(roots, path)).collect();
    }
    found.missed = missed
        .into_iter()
        .map(|path| path.into_os_string().into_vec())
        .collect();
    found
}

/// The folder right below its root that `path` is in, or the root itself.
fn top(roots: &[PathBuf], path: &Path) -> PathBuf {
    for root in roots {
        if let Ok(below) = path.strip_prefix(root) {
            return below
                .components()
                .next()
                .map_or_else(|| root.clone(), |first| root.join(first));
        }
    }
    path.to_path_buf()
}

/// Move out what the run left, as far as time allows, and say what was not
/// looked at.
pub(super) fn settle(
    guard_home: &Path,
    written: &Record,
    limit: Option<(usize, Duration)>,
) -> Result<Settled, Unchecked> {
    let path = |bytes: &Vec<u8>| PathBuf::from(OsString::from_vec(bytes.clone()));
    let mut quarantine = Quarantine::new(guard_home);
    let mut missed = walk::Missed {
        // A folder that was closed before the run is the reader's to open.
        closed: written.missed.iter().map(path).collect(),
        ..walk::Missed::default()
    };
    let before = missed.closed.clone();
    let mut changed = Vec::new();

    // First the repositories that were there, which are few and matter most.
    let mut budget = Budget::new(limit.unwrap_or(KNOWN_AFTER));
    for folder in &written.folders {
        let at = path(&folder.path);
        if walk::identity(&at) == Some((folder.dev, folder.ino)) && !before.contains(&at) {
            take_links(&at, written, &mut budget, &mut quarantine, &mut missed)?;
        }
    }

    let known: HashSet<(u64, u64)> = written
        .folders
        .iter()
        .map(|folder| (folder.dev, folder.ino))
        .collect();
    // Those whose links the search before the run did not reach.
    let blind: HashSet<(u64, u64)> = written
        .folders
        .iter()
        .filter(|folder| before.contains(&path(&folder.path)))
        .map(|folder| (folder.dev, folder.ino))
        .collect();
    let mut budget = Budget::new(limit.unwrap_or(NEW_AFTER));
    // Again after one was moved, since it may have been in front of another.
    let mut again = true;
    while again && !missed.too_large {
        again = false;
        for root in written.roots.iter().chain(&written.later).map(path) {
            for folder in walk::git_folders_reached(&root, &mut budget, true, &mut missed) {
                // Always so when the search before the run saw everything.
                let fresh = before.is_empty() || changed_since(&folder, written.started);
                // Also opens again what the run closed to its owner.
                let identity = match walk::links(&folder, &mut budget, true) {
                    Ok(Some(found)) => (found.dev, found.ino),
                    Ok(None) => continue,
                    Err(unchecked) => {
                        missed.add(folder, unchecked.too_large);
                        continue;
                    }
                };
                let was_there = known.contains(&identity);
                let reached = !folder.ancestors().any(|above| before.contains(above));
                if was_there {
                    // Moved, perhaps, so its links are looked at here too.
                    if !blind.contains(&identity) {
                        take_links(&folder, written, &mut budget, &mut quarantine, &mut missed)?;
                    }
                    continue;
                }
                if !fresh {
                    continue;
                }
                match startup::starts_a_program(&folder, &mut budget) {
                    // It stays, without the links the run left in it.
                    Ok(false) if reached => {
                        take_links(&folder, written, &mut budget, &mut quarantine, &mut missed)?;
                    }
                    Ok(false) => {}
                    Ok(true) if reached => again |= quarantine.take_repository(&folder)?,
                    Ok(true) if changed.contains(&folder) => {}
                    Ok(true) => changed.push(folder),
                    Err(unchecked) => missed.add(folder, unchecked.too_large),
                }
            }
        }
    }
    let mut notes = quarantine.report();
    if !changed.is_empty() {
        notes.push(format!(
            "HOL Guard found {} that changed while these tests ran and holds a hook, or a \
             setting that may start a program. It could not look there before the run, so it \
             moved nothing. Read the hooks and config before running Git there:{}",
            counted(changed.len(), "Git repository", "Git repositories"),
            listed(&changed)
        ));
    }
    let finished = !missed.too_large;
    let mut unseen: Vec<PathBuf> = missed
        .folders
        .into_iter()
        .filter(|path| missed.too_large || !before.contains(path))
        .collect();
    if !unseen.is_empty() {
        unseen.sort_by_key(|path| (path.components().count(), path.clone()));
        notes.push(format!(
            "HOL Guard could not look through all of this workspace for new Git repositories \
             after these tests: {} not searched to the end. Hooks and settings of the \
             repositories that were there could not be changed by the tests. If a test made or \
             moved a repository into one of these, read its hooks and config before running Git \
             there:{}",
            counted(unseen.len(), "folder was", "folders were"),
            listed(&unseen)
        ));
    }
    Ok(Settled { notes, finished })
}

/// Move every link that is new against `written` out of `folder`.
fn take_links(
    folder: &Path,
    written: &Record,
    budget: &mut Budget,
    quarantine: &mut Quarantine,
    missed: &mut walk::Missed,
) -> Result<(), Unchecked> {
    let found = match walk::links(folder, budget, true) {
        Ok(Some(found)) => found,
        Ok(None) => return Ok(()),
        Err(unchecked) => {
            missed.add(folder.to_path_buf(), unchecked.too_large);
            return Ok(());
        }
    };
    let known: HashSet<(u64, u64, &[u8])> = written
        .links
        .iter()
        .map(|link| (link.dev, link.ino, link.at.as_slice()))
        .collect();
    for link in &found.links {
        if !known.contains(&(link.dev, link.ino, link.at.as_slice())) {
            quarantine.take(folder, &found.descriptor, &link.at)?;
        }
    }
    Ok(())
}

/// Whether the folder, or a file in it that may start a program, changed after
/// `started`. The system keeps this time and no command can set it back.
fn changed_since(folder: &Path, started: u64) -> bool {
    let after = |path: &Path| match std::fs::symlink_metadata(path) {
        Ok(metadata) => u64::try_from(metadata.ctime()).is_ok_and(|at| at >= started),
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
    };
    let hooks = folder.join("hooks");
    after(folder)
        || ["HEAD", "config", "config.worktree", "commondir", "hooks"]
            .iter()
            .any(|name| after(&folder.join(name)))
        || std::fs::read_dir(hooks)
            .is_ok_and(|hooks| hooks.flatten().any(|hook| after(&hook.path())))
}

fn counted(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

fn listed(paths: &[PathBuf]) -> String {
    let mut text: String = paths
        .iter()
        .take(NAMED)
        .map(|path| format!("\n  {}", shown(path)))
        .collect();
    if paths.len() > NAMED {
        text.push_str(&format!("\n  and {} more", paths.len() - NAMED));
    }
    text
}

#[cfg(test)]
#[path = "git_data_links_reach_tests.rs"]
mod tests;
