//! What a list planned for the Windows sandbox would write over.
//!
//! `python3 calc.py > run.log; echo done` empties `run.log` before the
//! program starts. The sandbox does that in its private copy, and the copy is
//! carried back only over a file that did not change meanwhile. What is left
//! to answer is whether the content that was there may be lost. The hook asks
//! that here, and the sandbox asks it again right before it copies.

use super::losses;
use super::paths::git_ignores;
use crate::pretool::windows_workspace::{admitted, Action, Chain, FileStep, Link};
use crate::pretool::PathContext;
use guard_contracts::GuardExecutionEnvironmentV1;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The files with content that `chain` may save over, because Git ignores
/// them. `None` when a save would lose anything else.
///
/// A save over an empty file, over none, or over one the list removed itself
/// loses nothing here; the removal is judged for what it takes. One ignore
/// query is made at most, so two files to ask about keep the review. So does a
/// file with a second name, even an empty one: the sandbox's copy leaves it out.
pub fn replaceable_saves(
    chain: &Chain,
    context: PathContext<'_>,
    execution_environment: Option<&GuardExecutionEnvironmentV1>,
) -> Option<BTreeSet<PathBuf>> {
    let mut removals = Removals::default();
    let mut placed: Vec<&Path> = Vec::new();
    let mut at_risk = BTreeSet::new();
    for step in &chain.steps {
        removals.reach(step.link);
        match &step.action {
            Action::Remove { paths, .. } => removals.add(paths, step.link),
            Action::Files(
                FileStep::Copy { to, .. } | FileStep::Move { to, .. } | FileStep::Write { to, .. },
            ) => placed.push(to),
            Action::Run(run) if !run.scratch_log => {
                let Some(file) = &run.redirect else {
                    continue;
                };
                // The list puts a file there that is not there to be read yet.
                if placed.iter().any(|to| overlap(to, file)) {
                    return None;
                }
                if losses::has_another_name(file) {
                    return None;
                }
                if holds_content(file)? && !removals.took(file) {
                    at_risk.insert(file.clone());
                }
            }
            _ => {}
        }
    }
    let spared = at_risk.len() < 2
        && at_risk.iter().all(|file| {
            // A checkout inside the project may ignore what the project tracks.
            losses::in_the_same_checkout(file, &chain.root)
                && file
                    .parent()
                    .zip(file.file_name().and_then(|name| name.to_str()))
                    .is_some_and(|(folder, name)| {
                        git_ignores(folder, name, &chain.root, context, execution_environment)
                    })
        });
    spared.then_some(at_risk)
}

/// Whether the list being judged, read as `chain`, would save over work. A
/// list judged without its save is read again as it was issued.
pub(in crate::pretool) fn saves_over_work(
    chain: &Chain,
    context: PathContext<'_>,
    execution_environment: Option<&GuardExecutionEnvironmentV1>,
) -> bool {
    let issued = super::super::launch_folder::written().map(|issued| {
        let workspace = Path::new(context.cwd?);
        let read = |boxed| admitted(issued.text(), workspace, context.home_dir, boxed);
        read(true)
            .or_else(|| read(false))
            .map(|issued| issued.chain)
    });
    match issued {
        // No planner reads it, so the sandbox could not run it either.
        Some(None) => true,
        Some(Some(issued)) => replaceable_saves(&issued, context, execution_environment).is_none(),
        None => replaceable_saves(chain, context, execution_environment).is_none(),
    }
}

/// Whether `file` is there with content in it. `None` for anything that is no
/// plain file, and for one that cannot be looked at.
fn holds_content(file: &Path) -> Option<bool> {
    match std::fs::symlink_metadata(file) {
        Ok(found) => found.is_file().then_some(found.len() > 0),
        Err(error) => (error.kind() == std::io::ErrorKind::NotFound).then_some(false),
    }
}

/// The paths earlier steps of a list set out to remove, as far as a step can
/// count on it. The removal was judged as if it takes all it names, so a save
/// over a file it failed to take loses nothing more. Names are compared as they
/// are written: a folder may tell `Run.log` from `run.log`.
#[derive(Default)]
struct Removals<'a> {
    taken: Vec<(&'a Path, bool)>,
}

impl<'a> Removals<'a> {
    /// A step behind `;` or `||` runs although an earlier one failed, so it
    /// counts only on a removal that ran either way.
    fn reach(&mut self, link: Link) {
        if link != Link::And {
            self.taken.retain(|(_, certain)| *certain);
        }
    }

    /// A removal behind `&&` may not run. One of a folder may stop halfway.
    fn add(&mut self, paths: &'a [PathBuf], link: Link) {
        let ran = matches!(link, Link::First | Link::Then);
        self.taken.extend(paths.iter().map(|path| {
            let plain = std::fs::symlink_metadata(path).is_ok_and(|found| found.is_file());
            (path.as_path(), ran && plain)
        }));
    }

    fn took(&self, file: &Path) -> bool {
        self.taken.iter().any(|(path, _)| file.starts_with(path))
    }
}

/// Whether one path is the other or lies in it, as Windows compares names.
fn overlap(one: &Path, other: &Path) -> bool {
    let folded = |path: &Path| PathBuf::from(path.to_string_lossy().to_lowercase());
    let (one, other) = (folded(one), folded(other));
    one.starts_with(&other) || other.starts_with(&one)
}

#[cfg(test)]
#[path = "workspace_contained_entry_harm_saves_tests.rs"]
mod tests;
