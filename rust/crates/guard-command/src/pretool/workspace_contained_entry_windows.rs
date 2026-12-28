//! What contained entry asks on Windows, where the sandbox starts no shell.
//!
//! The sandbox runs only a list the step reader reads in full
//! ([`windows_workspace::split_boxed`]), and it runs such a list only when one
//! private copy of the folder can hold every step ([`boxable`]). Any other
//! text keeps its review. The screens that decide whether a command may enter
//! are the ones the other hosts use; this file adds what the step reader
//! leaves out of a command's text.

#![cfg_attr(unix, allow(dead_code))]

use super::super::super::windows_workspace::{self, Action, Chain, Program, Run};
use super::super::super::{workspace_contained, PathContext};
use super::budget;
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

/// Whether a read names something the private copy does not hold: a path from
/// the drive's root, a folder that is left out of the copy, or a short 8.3 name.
/// A folder's name counts only in a word that names a file, and only as a whole
/// part of it: `grep target notes.txt` reads `notes.txt`.
pub fn reads_past_the_copy(stages: &[Vec<String>]) -> bool {
    let live = |word: &String| {
        word.starts_with(['/', '\\']) || word.contains(":/") || word.contains(":\\")
    };
    let left_out = |word: &str| {
        word.to_ascii_lowercase()
            .split('/')
            .any(|name| name == "target" || name.contains('~') || NOT_COPIED.contains(&name))
    };
    stages.iter().flatten().any(live)
        || !windows_workspace::reader_step::admits(stages, |word| !left_out(word))
}

/// Whether one private copy can run all of `chain`. The runtime asks the same
/// about the plan it makes; a list it refuses there leaves a note, and the
/// next hook reviews it.
fn boxable(chain: &Chain, guard_home: &Path) -> bool {
    // The copy would hold Guard's own files, and a run could change them.
    if contained_entry::guard_home_within(&chain.root, guard_home).is_some() {
        return false;
    }
    let cargo = chain.steps.iter().any(|step| {
        matches!(&step.action, Action::Run(run) if matches!(run.program, Program::Cargo { .. }))
    });
    let mut changed = false;
    let fits = chain.steps.iter().all(|step| match &step.action {
        // The copy has no place for a file saved in a folder it leaves out,
        // and a build folder the list makes for itself gives a save none.
        Action::Run(Run {
            redirect: Some(file),
            scratch_log: false,
            ..
        }) if !windows_workspace::planned_save_target(chain, file)
            || !copied(&chain.root, file)
            || ((cargo || !file.parent().is_some_and(Path::is_dir))
                && in_build_folder(&chain.root, file)) =>
        {
            false
        }
        Action::Run(run) => match &run.program {
            Program::Reader { stages } => !changed || !reads_past_the_copy(stages),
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
        // A folder the copy leaves out is missing there.
        Action::Enter { directory, .. } | Action::List { directory } => {
            copied(&chain.root, directory)
        }
        _ => true,
    });
    fits && changed && windows_workspace::one_copy_runs(chain)
}

/// Whether `path` lies in a `target` folder at the root or beside a
/// `Cargo.toml`, which the copy leaves out when a step runs cargo.
fn in_build_folder(root: &Path, path: &Path) -> bool {
    path.ancestors().any(|folder| {
        folder
            .file_name()
            .is_some_and(|name| name.eq_ignore_ascii_case("target"))
            && folder.parent().is_some_and(|parent| {
                parent.starts_with(root) && (parent == root || parent.join("Cargo.toml").is_file())
            })
    })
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
    windows_workspace::split_boxed(text, Path::new(cwd), home).filter(|chain| {
        fits_command_line(text)
            && boxable(chain, guard_home)
            && !windows_workspace::cargo_step::has_unstartable_build(chain)
    })
}

fn refused(guard_home: &Path, root: &Path, text: &str) -> bool {
    contained_box_refusal::refused(Some(guard_home), root)
        || contained_box_refusal::refused_command(guard_home, root, text)
}

/// The folder the launch of `text` roots its box in, or `None` when the
/// sandbox cannot run it or refused it before.
pub(super) fn launch_root(context: PathContext<'_>, text: &str) -> Option<PathBuf> {
    launch_chain(context, text)
        .map(|chain| crate::runtime_read_paths::strip_verbatim_prefix(chain.root))
}

/// The list the sandbox launches for `text`, by the same rule.
pub(in crate::pretool) fn launch_chain(context: PathContext<'_>, text: &str) -> Option<Chain> {
    // The call may be read here without its redirects, and that text has no
    // note of its own.
    if call_refused() {
        return None;
    }
    let guard_home = Path::new(context.guard_home?);
    let chain = boxed(text, context.cwd?, context.home_dir, guard_home)?;
    (!refused(guard_home, &chain.root, text)).then_some(chain)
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
    // With the switch off the gate in the Guard home is all that is read.
    if !cfg!(windows) || !contained_entry::enabled(Some(guard_home), harness) {
        return false;
    }
    // This runs before the call is judged, so it shares the screens' time. A
    // list it could not finish reading may have a note, and keeps its review.
    let _screens = budget::begin();
    let refused = boxed(text, cwd, context.home_dir, guard_home).is_some_and(|chain| {
        // Raw saved-list stops must survive redirect-free reevaluation.
        let saves = chain.steps.len() > 1
            && chain.steps.iter().any(|step| {
                matches!(&step.action, Action::Run(run) if run.redirect.is_some() && !run.scratch_log)
            });
        refused(guard_home, &chain.root, text)
            || (saves && crate::pretool::generic::saved_list_raw_keeps_review(text))
    });
    refused || budget::spent()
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
    fn a_word_is_a_folder_the_copy_lacks_only_as_a_whole_part_of_a_name() {
        let grep = |words: [&str; 2]| {
            let words = ["grep"].into_iter().chain(words);
            run(Program::Reader {
                stages: vec![words.map(str::to_owned).collect()],
            })
        };
        for words in [["target", "notes.txt"], ["x", "target-notes.txt"]] {
            assert!(fits(vec![run(Program::Go), grep(words)]), "{words:?}");
        }
        for words in [
            ["target", "target/a"],
            ["x", "src/target/a"],
            ["x", "NODE_M~1/a"],
        ] {
            assert!(!fits(vec![run(Program::Go), grep(words)]), "{words:?}");
        }
    }

    #[test]
    fn automatic_entry_needs_an_existing_save_parent_and_preserves_cargo_withholding() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().join("work");
        let guard = fixture.path().join("guard");
        std::fs::create_dir_all(root.join("target")).unwrap();
        std::fs::create_dir_all(&guard).unwrap();
        let root = crate::runtime_read_paths::strip_verbatim_prefix(root.canonicalize().unwrap());
        let guard = guard.canonicalize().unwrap();
        let can = |relative, program| {
            let Action::Run(mut save) = run(program) else {
                unreachable!()
            };
            save.cwd = root.clone();
            save.redirect = Some(root.join(relative));
            let chain = Chain {
                root: root.clone(),
                steps: vec![Step {
                    link: Link::First,
                    action: Action::Run(save),
                }],
            };
            boxable(&chain, &guard)
        };
        assert!(can("run.log", Program::Go));
        assert!(can("target/run.log", Program::Go));
        assert!(!can("target/run.log", Program::Cargo { toolchain: None }));
        assert!(!can("missing/run.log", Program::Go));
        assert!(!can("target", Program::Go));
    }

    #[test]
    fn a_folder_the_copy_lacks_is_neither_entered_nor_listed() {
        for (name, whole) in [("src", true), ("node_modules/a", false), (".git", false)] {
            let directory = Path::new("/w").join(name);
            let entered = Action::Enter {
                directory: directory.clone(),
                announce: false,
            };
            for step in [entered, Action::List { directory }] {
                assert_eq!(fits(vec![run(Program::Go), step]), whole, "{name}");
            }
        }
    }

    fn payload(text: &str) -> Value {
        serde_json::json!({"tool_name": "Bash", "tool_input": {"command": text}})
    }

    /// With the switch off the folder and the notes are not even looked at: a
    /// note that names the list changes nothing, and with no time left the
    /// answer is still the one the call always got.
    #[test]
    fn a_call_with_the_switch_off_is_not_looked_up() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path().canonicalize().unwrap();
        let (app, guard) = (home.join("app"), home.join("guard"));
        std::fs::create_dir_all(app.join("docs")).unwrap();
        std::fs::create_dir_all(&guard).unwrap();
        std::fs::write(app.join("package.json"), "{}").unwrap();
        std::fs::write(app.join("a.txt"), "a").unwrap();
        let text = "rm a.txt && ls docs";
        let context = PathContext {
            cwd: app.to_str(),
            home_dir: home.to_str(),
            guard_home: guard.to_str(),
            ..Default::default()
        };
        let asked = || {
            let _call = open_call(context, "claude-code", &payload(text));
            call_refused()
        };
        let switch = |names: &[&str]| {
            let names = names.iter().map(|name| (*name).to_owned()).collect();
            let gate = contained_entry::Gate::new(names).unwrap();
            contained_entry::write(&guard, &gate).unwrap();
        };
        let root = windows_workspace::split_boxed(text, &app, home.to_str())
            .unwrap()
            .root;
        assert!(contained_box_refusal::record_command(&guard, &root, text));
        switch(&[]);
        assert!(!asked());
        budget::with_left(std::time::Duration::ZERO, || assert!(!asked()));
        // Only Windows has a box to look up.
        switch(&["claude-code"]);
        assert_eq!(asked(), cfg!(windows));
        if cfg!(windows) {
            std::fs::write(app.join("calc.py"), "print(1)\n").unwrap();
            let literal = ["glsa_", "Q7mR2vY5hF9kD4cX8zN3sP6t"].concat();
            let plain = "python3 calc.py > run.log; echo okay";
            for (word, held) in [("okay", false), (literal.as_str(), true)] {
                let text = plain.replace("okay", word);
                assert!(boxed(&text, context.cwd.unwrap(), context.home_dir, &guard).is_some());
                let _call = open_call(context, "claude-code", &payload(&text));
                assert_eq!(call_refused(), held);
                assert_eq!(launch_chain(context, plain).is_none(), held);
            }
        }
    }

    #[test]
    fn a_walk_that_outlasts_the_hooks_time_is_refused() {
        let home = tempfile::tempdir().unwrap();
        let app = home.path().canonicalize().unwrap().join("app");
        let guard = home.path().join("guard");
        std::fs::create_dir_all(app.join("docs")).unwrap();
        std::fs::write(app.join("package.json"), "{}").unwrap();
        std::fs::write(app.join("docs/guide.md"), "x").unwrap();
        for text in ["cp -r docs copy", "rm -r docs && ls"] {
            let read = || boxed(text, app.to_str().unwrap(), home.path().to_str(), &guard);
            assert!(read().is_some(), "{text}");
            budget::with_left(std::time::Duration::ZERO, || {
                let _screens = budget::begin();
                assert!(read().is_none(), "{text}");
            });
        }
    }

    /// A lookup that ran out of time says nothing about a note, so the call
    /// keeps its review.
    #[cfg(windows)]
    #[test]
    fn a_lookup_out_of_time_keeps_the_review() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path().canonicalize().unwrap();
        let (app, guard) = (home.join("app"), home.join("guard"));
        std::fs::create_dir_all(app.join("docs")).unwrap();
        std::fs::create_dir_all(&guard).unwrap();
        std::fs::write(app.join("package.json"), "{}").unwrap();
        let names = std::iter::once("claude-code".to_owned()).collect();
        contained_entry::write(&guard, &contained_entry::Gate::new(names).unwrap()).unwrap();
        let context = PathContext {
            cwd: app.to_str(),
            home_dir: home.to_str(),
            guard_home: guard.to_str(),
            ..Default::default()
        };
        let asked = || launch_refused(context, "claude-code", &payload("cp -r docs copy"));
        assert!(!asked());
        budget::with_left(std::time::Duration::ZERO, || assert!(asked()));
    }

    #[test]
    fn the_command_line_bound_counts_what_quoting_adds() {
        assert!(fits_command_line(&"a".repeat(MAX_TEXT_UNITS)));
        assert!(!fits_command_line(&"\"".repeat(MAX_TEXT_UNITS / 2 + 1)));
    }
}
