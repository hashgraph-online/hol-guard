//! What one contained run's Linux box was built from, next to its stage timers.
//!
//! The stage timers (`guard_command::contained_stage_clock`) say how long the
//! preparation took. These say how much there was to prepare: how often a box
//! was prepared, how many files it maps and how large they are, and in which
//! kind of place the folder of its programs lies. That kind is one of a few
//! fixed words, never the folder itself, so a record holds no path, no command
//! and no name. This is measurement only and nothing here decides anything.
//!
//! The counts are per thread, because one sink process runs one run on one
//! thread.
#![cfg_attr(not(unix), allow(dead_code))]

use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::BTreeSet;

/// The kind of place a runtime folder lies in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RootClass {
    /// Only the system folders that every box gets.
    System,
    UsrLocal,
    /// The folder a hosted build machine keeps its toolchains in.
    ToolCache,
    Home,
    Workspace,
    Other,
}

/// The counts of one run. Empty for a run that prepared no Linux box.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BoxFacts {
    /// Boxes prepared: one for the command, one more for each step of a list
    /// and for a runtime that has to be asked what it offers.
    pub(crate) preparations: u32,
    /// The files the boxes map as sealed copies, and their bytes.
    pub(crate) mapped_files: u32,
    pub(crate) mapped_bytes: u64,
    pub(crate) runtime_roots: BTreeSet<RootClass>,
}

impl BoxFacts {
    pub(crate) fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

thread_local! {
    static FACTS: RefCell<BoxFacts> = RefCell::new(BoxFacts::default());
}

/// What this thread's run has counted so far.
pub(crate) fn snapshot() -> BoxFacts {
    FACTS
        .try_with(|facts| facts.borrow().clone())
        .unwrap_or_default()
}

/// Clear this thread's counts, for the start of a run.
pub(crate) fn reset() {
    let _ = FACTS.try_with(|facts| *facts.borrow_mut() = BoxFacts::default());
}

#[cfg(any(target_os = "linux", test))]
mod linux {
    use super::{BoxFacts, RootClass, FACTS};
    use std::path::{Path, PathBuf};

    fn change(work: impl FnOnce(&mut BoxFacts)) {
        let _ = FACTS.try_with(|facts| work(&mut facts.borrow_mut()));
    }

    fn class(root: &Path, workspace: &Path, home: Option<&Path>) -> RootClass {
        if root.starts_with(workspace) {
            RootClass::Workspace
        } else if root.starts_with("/usr/local") {
            RootClass::UsrLocal
        } else if root
            .iter()
            .any(|part| part == "hostedtoolcache" || part == "toolcache")
        {
            RootClass::ToolCache
        } else if home.is_some_and(|home| root.starts_with(home)) {
            RootClass::Home
        } else if ["/usr", "/lib", "/lib64", "/bin", "/sbin"]
            .iter()
            .any(|system| root.starts_with(system))
        {
            RootClass::System
        } else {
            RootClass::Other
        }
    }

    /// A box is being prepared.
    pub(crate) fn preparing() {
        change(|facts| facts.preparations = facts.preparations.saturating_add(1));
    }

    /// The box may run `programs`, and `roots` are the folders some of them need. A program of
    /// the workspace or of the system has no such folder, so its own place is counted too.
    pub(crate) fn runtime_roots(
        roots: &[PathBuf],
        programs: &[PathBuf],
        workspace: &Path,
        home: Option<&Path>,
    ) {
        change(|facts| {
            let roots = roots.iter().map(|root| class(root, workspace, home));
            facts.runtime_roots.extend(roots);
            let programs = programs
                .iter()
                .map(|program| class(program, workspace, home));
            facts.runtime_roots.extend(
                programs.filter(|place| matches!(place, RootClass::System | RootClass::Workspace)),
            );
        });
    }

    /// The box maps files of these sizes.
    pub(crate) fn mapped(sizes: impl Iterator<Item = u64>) {
        change(|facts| {
            for bytes in sizes {
                facts.mapped_files = facts.mapped_files.saturating_add(1);
                facts.mapped_bytes = facts.mapped_bytes.saturating_add(bytes);
            }
        });
    }
}
#[cfg(any(target_os = "linux", test))]
pub(crate) use linux::{mapped, preparing, runtime_roots};

#[cfg(test)]
#[path = "contained_box_facts_tests.rs"]
mod tests;
