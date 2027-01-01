//! The sink's side of the check of Git's data after a macOS run.

use std::path::{Path, PathBuf};

use super::runner::Launch;
use super::{Failure, Outcome, SANDBOX_UNAVAILABLE};
use crate::git_data_links::{self, Roots};

const TOO_LARGE_REASON: &str = "workspace_contained_link_check_budget";

/// Where one run may write Git's data. What earlier runs left there is settled.
pub(super) struct Places<'a> {
    guard_home: &'a Path,
    searched: Vec<PathBuf>,
    later: Vec<PathBuf>,
}

impl<'a> Places<'a> {
    /// Settle what earlier runs left. This may move links, so it ends before
    /// anything is kept or written down for this run.
    pub(super) fn settled(launch: &Launch<'a>) -> Outcome<Self> {
        let mut searched = vec![launch.workspace.to_path_buf()];
        if let Some((common, _)) =
            guard_command::restricted_pytest::linked_git_journal_scope(&launch.plan.linked_git)
        {
            searched.push(common);
        }
        let places = Self {
            guard_home: launch.guard_home,
            searched,
            later: launch.session_tmp.iter().map(PathBuf::from).collect(),
        };
        let notes = git_data_links::settle_first(places.guard_home, &places.roots())
            .map_err(|unchecked| not_run(&unchecked))?;
        say(launch, &notes);
        Ok(places)
    }

    fn roots(&self) -> Roots<'_> {
        Roots {
            searched: &self.searched,
            later: &self.later,
            new_repositories: false,
        }
    }
}

fn not_run(unchecked: &git_data_links::Unchecked) -> Failure {
    let reason = if unchecked.too_large {
        TOO_LARGE_REASON
    } else {
        SANDBOX_UNAVAILABLE
    };
    Failure::new(
        reason,
        format!(
            "HOL Guard did not run this command: it could not check Git's data first: {}.",
            unchecked.detail
        ),
    )
}

pub(super) struct Watch {
    record: Option<PathBuf>,
}

impl Watch {
    /// Write down Git's links before the box starts. A folder too large to
    /// read is normally reviewed before this; refusing here is the safety net.
    pub(super) fn begin(
        places: &Places<'_>,
        marker: Option<&str>,
        sentinel: Option<&str>,
    ) -> Outcome<Self> {
        let marks = marker.zip(sentinel);
        let marks = marks.map(|(marker, sentinel)| (Path::new(marker), Path::new(sentinel)));
        let owner = std::process::id();
        git_data_links::write_down(places.guard_home, &places.roots(), marks, owner)
            .map(|record| Self { record })
            .map_err(|unchecked| not_run(&unchecked))
    }

    /// Remove the note of a run whose box never started.
    pub(super) fn forget(self) {
        if let Some(record) = self.record {
            let _ = std::fs::remove_file(record);
        }
    }

    /// Call only once every process of the box has ended. A check that cannot
    /// finish leaves the command's own result as it is and keeps the note.
    pub(super) fn finish(&self, launch: &Launch<'_>) {
        let Some(record) = self.record.as_ref() else {
            return;
        };
        match git_data_links::finish(launch.guard_home, record) {
            Ok(notes) => say(launch, &notes),
            Err(unchecked) => {
                launch.git_unchecked.set(true);
                say(
                    launch,
                    &[git_data_links::unchecked_message(&unchecked.detail)],
                );
            }
        }
    }
}

fn say(launch: &Launch<'_>, notes: &[String]) {
    for note in notes {
        launch
            .signals
            .output
            .err(format!("\n[HOL Guard] {note}\n").as_bytes());
    }
}
