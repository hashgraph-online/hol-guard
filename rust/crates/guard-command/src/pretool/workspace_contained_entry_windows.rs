//! What contained entry asks on Windows, where the sandbox starts no shell.
//!
//! The sandbox runs only a list the step reader reads in full
//! ([`windows_workspace::split_boxed`]), and it runs such a list only when one
//! private copy of the folder can hold every step ([`boxable`]). Any other
//! text keeps its review. The screens that decide whether a command may enter
//! are the ones the other hosts use; this file adds what the step reader
//! leaves out of a command's text.

#![cfg_attr(unix, allow(dead_code))]

use super::super::super::windows_workspace::{self, Action, Chain, Program};
use super::super::super::{workspace_contained, PathContext};
use crate::{contained_box_refusal, contained_entry, CanonicalCommandV1};
use guard_contracts::{GuardExecutionEnvironmentV1, PreToolResultV1};
use serde_json::Value;
use std::cell::Cell;
use std::path::{Path, PathBuf};

/// A process's command line holds 32,767 units; the rest is for the options.
pub(crate) const MAX_TEXT_UNITS: usize = 24_000;
/// Folders the private copy never holds. A read of one inside the copy would
/// answer that it is missing.
const NOT_COPIED: [&str; 4] = [".git", "node_modules", "__pycache__", ".venv"];

/// The folder a call may be boxed in.
pub(super) fn workspace(cwd: &str, home: Option<&str>) -> Option<PathBuf> {
    if cfg!(windows) {
        windows_workspace::admitted_root(Path::new(cwd), home)
            .map(crate::runtime_read_paths::strip_verbatim_prefix)
    } else {
        super::workspace_admissible(Path::new(cwd), home.map(Path::new))
    }
}

/// Whether `text` fits the sandbox's command line, quoting included.
pub fn fits_command_line(text: &str) -> bool {
    text.encode_utf16().count() + text.matches(['"', '\\']).count() <= MAX_TEXT_UNITS
}

/// Whether a reader's word names something the private copy does not hold: a
/// path from the drive's root, or a folder that is left out of the copy.
pub fn reads_past_the_copy(word: &str) -> bool {
    let word = word.to_ascii_lowercase();
    word.starts_with(['/', '\\'])
        || word.contains(":/")
        || word.contains(":\\")
        || word.contains("target")
        || NOT_COPIED[1..].iter().any(|name| word.contains(name))
}

/// Whether one private copy can run all of `chain`. The runtime asks the same
/// about the plan it makes; a list it refuses there leaves a note, and the
/// next hook reviews it.
fn boxable(chain: &Chain, guard_home: &Path) -> bool {
    // The copy would hold Guard's own files, and a run could change them.
    if contained_entry::guard_home_within(&chain.root, guard_home).is_some() {
        return false;
    }
    let mut changed = false;
    let fits = chain.steps.iter().all(|step| match &step.action {
        Action::Run(run) => match &run.program {
            Program::Reader { stages } => {
                !changed
                    || !stages
                        .iter()
                        .flatten()
                        .any(|word| reads_past_the_copy(word))
            }
            // It is started from the environment the workspace holds.
            Program::Pytest { .. } => false,
            _ => {
                changed = true;
                true
            }
        },
        Action::Remove { paths, .. } => {
            changed = true;
            paths.iter().all(|path| copied(&chain.root, path))
        }
        Action::Files(files) => {
            changed = true;
            files.fits(&|path| copied(&chain.root, path))
        }
        // It would see the live files, not the copy.
        Action::Host(_) => false,
        _ => true,
    });
    fits && changed
}

fn copied(root: &Path, path: &Path) -> bool {
    path.strip_prefix(root).is_ok_and(|path| {
        let path = path
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase();
        !path.split('/').any(|name| NOT_COPIED.contains(&name))
            && !crate::credential_patterns::withholds(&path)
    })
}

/// `text` as a list the sandbox may run whole for this harness.
fn boxed(text: &str, cwd: &str, home: Option<&str>, guard_home: &Path) -> Option<Chain> {
    windows_workspace::split_boxed(text, Path::new(cwd), home)
        .filter(|chain| fits_command_line(text) && boxable(chain, guard_home))
}

fn refused(guard_home: &Path, root: &Path, text: &str) -> bool {
    contained_box_refusal::refused(Some(guard_home), root)
        || contained_box_refusal::refused_command(guard_home, root, text)
}

/// The folder the launch of `text` roots its box in, or `None` when the
/// sandbox cannot run it or refused it before.
pub(super) fn launch_root(context: PathContext<'_>, text: &str) -> Option<PathBuf> {
    // The call may be read here without its redirects, and that text has no
    // note of its own.
    if call_refused() {
        return None;
    }
    let guard_home = Path::new(context.guard_home?);
    let chain = boxed(text, context.cwd?, context.home_dir, guard_home)?;
    (!refused(guard_home, &chain.root, text))
        .then(|| crate::runtime_read_paths::strip_verbatim_prefix(chain.root))
}

thread_local! {
    /// Whether a launch refused the call that is open now.
    static REFUSED: Cell<bool> = const { Cell::new(false) };
}

/// One hook call, closed when dropped.
pub(in crate::pretool) struct RefusedCall(bool);

/// Look for a refusal of this call as the harness sent it. The call is also
/// read without its redirects or settings, and that text has no note.
#[must_use]
pub(in crate::pretool) fn open_call(
    context: PathContext<'_>,
    harness: &str,
    payload: &Value,
) -> RefusedCall {
    let refused = launch_refused(context, harness, payload);
    RefusedCall(REFUSED.with(|call| call.replace(refused)))
}

impl Drop for RefusedCall {
    fn drop(&mut self) {
        REFUSED.with(|call| call.set(self.0));
    }
}

/// Whether a launch refused this call's list a short time ago. Without the
/// harness's switch no list goes to the box, so nothing changes.
pub(in crate::pretool) fn launch_refused(
    context: PathContext<'_>,
    harness: &str,
    payload: &Value,
) -> bool {
    if call_refused() {
        return true;
    }
    let command = payload.pointer("/tool_input/command");
    let (Some(text), Some(cwd), Some(guard_home)) = (
        command.and_then(Value::as_str),
        context.cwd,
        context.guard_home.map(Path::new),
    ) else {
        return false;
    };
    cfg!(windows)
        && contained_entry::enabled(Some(guard_home), harness)
        && boxed(text, cwd, context.home_dir, guard_home)
            .is_some_and(|chain| refused(guard_home, &chain.root, text))
}

pub(in crate::pretool) fn call_refused() -> bool {
    REFUSED.with(Cell::get)
}

/// What the step reader leaves out of the text it runs, and what its programs
/// do, judged as the classifier's own route judges them.
pub(super) fn steps_keep_review(
    result: &mut PreToolResultV1,
    model: &CanonicalCommandV1,
    text: Option<&str>,
    context: PathContext<'_>,
    environment: Option<&GuardExecutionEnvironmentV1>,
) -> bool {
    if !cfg!(windows) {
        return false;
    }
    let (Some(text), Some(cwd)) = (text, context.cwd) else {
        return true;
    };
    windows_workspace::split_boxed(text, Path::new(cwd), context.home_dir).is_none_or(|chain| {
        workspace_contained::windows_list_keeps_review(
            result,
            model,
            &chain,
            text,
            context,
            environment,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::super::super::super::windows_workspace::{Link, Run, Stderr, Step};
    use super::*;

    fn run(program: Program) -> Action {
        Action::Run(Run {
            cwd: "/w".into(),
            program,
            arguments: Vec::new(),
            stderr: Stderr::Keep,
            output: None,
            redirect: None,
            scratch_log: false,
        })
    }

    fn read(word: &str) -> Action {
        run(Program::Reader {
            stages: vec![vec!["grep".into(), "x".into(), word.into()]],
        })
    }

    fn remove(path: &str) -> Action {
        Action::Remove {
            paths: vec![Path::new("/w").join(path)],
            recursive: true,
            force: true,
        }
    }

    fn fits(actions: Vec<Action>) -> bool {
        let steps = actions.into_iter().map(|action| Step {
            link: Link::Then,
            action,
        });
        let chain = Chain {
            root: "/w".into(),
            steps: steps.collect(),
        };
        boxable(&chain, Path::new("/elsewhere"))
    }

    #[test]
    fn one_copy_runs_a_tool_a_removal_and_a_read_of_what_they_left() {
        assert!(fits(vec![run(Program::Go), read("src/a.txt")]));
        assert!(fits(vec![remove("build"), run(Program::Go)]));
        // A read before anything has changed still reads the live folder.
        assert!(fits(vec![read("node_modules/a"), run(Program::Go)]));
    }

    #[test]
    fn a_step_one_copy_cannot_answer_keeps_the_list_out() {
        assert!(!fits(vec![read("src/a.txt")]));
        for name in [".git/hooks", "a/node_modules", ".venv", ".env"] {
            assert!(!fits(vec![remove(name)]), "{name}");
        }
        assert!(!fits(vec![Action::Remove {
            paths: vec!["/other/a".into()],
            recursive: false,
            force: false,
        }]));
        for word in ["/etc/a", "C:/a", "c:\\a", "node_modules/a", "target/a"] {
            assert!(!fits(vec![run(Program::Go), read(word)]), "{word}");
        }
    }

    #[test]
    fn the_command_line_bound_counts_what_quoting_adds() {
        assert!(fits_command_line(&"a".repeat(MAX_TEXT_UNITS)));
        assert!(!fits_command_line(&"\"".repeat(MAX_TEXT_UNITS / 2 + 1)));
    }
}
