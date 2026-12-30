//! The sink's side of the check of Git's data after a macOS run.

use std::path::{Path, PathBuf};

use super::runner::Launch;
use super::{Failure, Outcome, SANDBOX_UNAVAILABLE};
use crate::git_data_links::{self, Roots};

const TOO_LARGE_REASON: &str = "workspace_contained_link_check_budget";
const SLOW_REASON: &str = "workspace_contained_link_check_slow";

pub(super) struct Watch {
    record: Option<PathBuf>,
}

impl Watch {
    /// Write down Git's links before the box starts. A folder too large to
    /// read is normally reviewed before this; refusing here is the safety net.
    pub(super) fn begin(
        launch: &Launch<'_>,
        marker: Option<String>,
        sentinel: Option<String>,
    ) -> Outcome<Self> {
        let mut searched = vec![launch.workspace.to_path_buf()];
        if let Some((common, _)) =
            guard_command::restricted_pytest::linked_git_journal_scope(&launch.plan.linked_git)
        {
            searched.push(common);
        }
        let later: Vec<PathBuf> = launch.session_tmp.iter().map(PathBuf::from).collect();
        let roots = Roots {
            searched: &searched,
            later: &later,
            new_repositories: false,
        };
        let marks = marker.as_deref().zip(sentinel.as_deref());
        let marks = marks.map(|(marker, sentinel)| (Path::new(marker), Path::new(sentinel)));
        let begun = git_data_links::begin(launch.guard_home, &roots, marks, std::process::id())
            .map_err(|unchecked| {
                let reason = if unchecked.slow {
                    SLOW_REASON
                } else if unchecked.too_large {
                    TOO_LARGE_REASON
                } else {
                    SANDBOX_UNAVAILABLE
                };
                Failure::new(
                    reason,
                    format!(
                        "HOL Guard did not run this command: it could not check Git's data \
                             first: {}.",
                        unchecked.detail
                    ),
                )
            })?;
        say(launch, &begun.notes);
        Ok(Self {
            record: begun.record,
        })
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
