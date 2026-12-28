//! What a Python program inside a Windows chain keeps its review for.

use super::super::generic::workspace_redirects::may_run_unread_code;
use super::super::script_content::fed;
use super::super::windows_workspace::{Action, Chain, Program};
use super::*;
use std::path::PathBuf;

const END: &str = "HOL_GUARD_PY_END";

/// [`windows_content_keeps_review`] for each Python program the chain runs,
/// read as a bare heredoc: a `timeout` or settings in front of the
/// interpreter must not hide what the program does.
///
/// A program that runs somewhere other than the session's folder is read from
/// there as well as from the session's folder and the chain's root, and keeps
/// its review when any of the readings would. Its imports have to resolve
/// from the folder it runs in, and it may not load code no reading opened,
/// the same rules a program after a `cd` has on the other hosts.
pub(super) fn windows_python_steps_keep_review(
    result: &mut PreToolResultV1,
    model: &CanonicalCommandV1,
    chain: &Chain,
    context: PathContext<'_>,
) -> bool {
    chain.steps.iter().any(|step| {
        let Action::Run(run) = &step.action else {
            return false;
        };
        let Program::Python {
            source,
            environment,
            runtime_arguments,
            ..
        } = &run.program
        else {
            return false;
        };
        if source.lines().any(|line| line.trim() == END) {
            return true;
        }
        let Some(places) = Places::of(&run.cwd, &chain.root, context) else {
            return true;
        };
        // A search path decides which modules start with the program, so the
        // program is read with it as well, wherever it stood in the command.
        let search_path = environment
            .iter()
            .rfind(|(name, _)| name == "PYTHONPATH")
            .filter(|_| !runtime_arguments.iter().any(|flag| flag.contains('I')))
            .map(|(_, value)| format!("PYTHONPATH={value} "))
            .unwrap_or_default();
        if places.moved && may_run_unread_code(source) {
            return true;
        }
        let launch = format!("{search_path}python3 -");
        let mut settings = vec![""];
        if !search_path.is_empty() {
            settings.push(&search_path);
        }
        settings.into_iter().any(|setting| {
            let bare = format!("{setting}python3 - <<'{END}'\n{source}\n{END}");
            if places.moved
                && places
                    .others
                    .iter()
                    .any(|root| fed::imports_only_from(&bare, &launch, root, &run.cwd))
            {
                return true;
            }
            let Ok(bare_model) = crate::parse_command(&crate::CommandModelRequestV1 {
                command: bare.clone(),
                dialect: model.dialect.clone(),
                transport: model.transport.clone(),
                extraction_provenance: model.extraction_provenance.clone(),
            }) else {
                return true;
            };
            windows_content_keeps_review(result, &bare_model, &bare, context)
                || (places.moved
                    && places.others.iter().chain([&run.cwd]).any(|folder| {
                        let Some(folder) = folder.to_str() else {
                            return true;
                        };
                        let context = PathContext {
                            cwd: Some(folder),
                            ..context
                        };
                        windows_content_keeps_review(result, &bare_model, &bare, context)
                    }))
        })
    })
}

/// Whether a script step with a `PYTHONPATH` in front keeps its review once
/// it is read in the folder it runs in. The checks on the whole list leave out
/// a script that runs after a `cd`, with the modules the setting brings in.
pub(super) fn windows_set_scripts_keep_review(
    result: &mut PreToolResultV1,
    chain: &Chain,
    context: PathContext<'_>,
) -> bool {
    chain.steps.iter().any(|step| {
        let Action::Run(run) = &step.action else {
            return false;
        };
        let Program::PythonScript {
            script,
            python_path: Some(folder),
            ..
        } = &run.program
        else {
            return false;
        };
        let plain = |c: char| c.is_ascii_alphanumeric() || "._-/".contains(c);
        if script.contains('\'') || !folder.chars().all(plain) {
            return true;
        }
        let bare = format!("PYTHONPATH={folder} python3 '{script}'");
        let (Some(model), Some(cwd)) = (super::posix_model(&bare), run.cwd.to_str()) else {
            return true;
        };
        let context = PathContext {
            cwd: Some(cwd),
            ..context
        };
        windows_content_keeps_review(result, &model, &bare, context)
    })
}

/// The folders a step's program is read from.
struct Places {
    /// Whether the program runs outside the session's own folder.
    moved: bool,
    /// The session's folder and the chain's root.
    others: Vec<PathBuf>,
}

impl Places {
    fn of(cwd: &Path, root: &Path, context: PathContext<'_>) -> Option<Self> {
        let session = std::fs::canonicalize(context.cwd?).ok()?;
        let session = super::super::sink_peel::python_resolved(&session, session.clone());
        let moved = cwd != session;
        let mut others = vec![session];
        if others[0] != root {
            others.push(root.to_path_buf());
        }
        Some(Self { moved, others })
    }
}
