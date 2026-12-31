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
    chain.steps.iter().enumerate().any(|(index, step)| {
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
        // An earlier program or file mutation can change the module the
        // final launch imports, after the host scan read its original bytes.
        // Only known topology-preserving steps may precede this new route.
        if chain.steps[..index].iter().any(|earlier| {
            // A reader that saves nothing only prints.
            if matches!(&earlier.action, Action::Run(run)
                if matches!(run.program, Program::Reader { .. }) && run.redirect.is_none())
            {
                return false;
            }
            !matches!(
                earlier.action,
                Action::Enter { .. }
                    | Action::Print { .. }
                    | Action::PrintStatus { .. }
                    | Action::SaveStatus
                    | Action::List { .. }
                    | Action::Fail { .. }
            )
        }) {
            return true;
        }
        if !local_import_formats_are_readable(&run.cwd.join(folder)) {
            return true;
        }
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
        // A script's source graph can stop at unread startup modules or
        // imported files. Unlike the older content screen, this admission
        // needs every candidate it would load to have been read.
        let findings = super::super::script_content::assess(&model, context);
        !matches!(
            findings.as_slice(),
            [only] if only.complete && !only.sources.iter().any(|source| may_run_unread_code(source))
        )
            || windows_content_keeps_review(result, &model, &bare, context)
    })
}

/// The added directory may contain ordinary imports and startup modules.
/// The source graph reads regular .py files, not native or sourceless
/// bytecode modules. Stay within that known format on the added path, also
/// when a package below it holds a module. An incomplete walk is not proof.
/// This bounds the new path only; it is not a replacement Python loader.
fn local_import_formats_are_readable(folder: &std::path::Path) -> bool {
    const MAX_ENTRIES: usize = 4096;
    const MAX_DEPTH: usize = 16;
    // The longest module the source graph reads.
    const MAX_MODULE_BYTES: u64 = 256 * 1024;
    // The box layer and every script run omit these names, case-insensitively.
    const WITHHELD: [&str; 4] = [".git", "node_modules", "__pycache__", ".venv"];
    let mut pending = vec![(folder.to_path_buf(), 0)];
    let mut count = 0;
    while let Some((folder, depth)) = pending.pop() {
        let Ok(metadata) = folder.symlink_metadata() else {
            return false;
        };
        if !metadata.is_dir() || !plain_import_entry(&metadata) {
            return false;
        }
        let Ok(entries) = std::fs::read_dir(folder) else {
            return false;
        };
        for entry in entries {
            count += 1;
            if count > MAX_ENTRIES || super::entry::budget::spent() {
                return false;
            }
            let Ok(entry) = entry else {
                return false;
            };
            let name = entry.file_name();
            let Some(name) = name.to_str().filter(|name| name.is_ascii()) else {
                return false;
            };
            let folded = name.to_ascii_lowercase();
            if WITHHELD.contains(&folded.as_str()) {
                continue;
            }
            let path = entry.path();
            let Ok(metadata) = path.symlink_metadata() else {
                return false;
            };
            if !plain_import_entry(&metadata) {
                return false;
            }
            // Startup packages or alternate startup spellings are not
            // established by the ordinary file-only startup scan.
            if ["sitecustomize", "usercustomize"].iter().any(|stem| {
                folded == *stem
                    || folded
                        .strip_prefix(*stem)
                        .is_some_and(|tail| tail.starts_with('.'))
            }) && !(matches!(name, "sitecustomize.py" | "usercustomize.py")
                && metadata.is_file())
            {
                return false;
            }
            if metadata.is_dir() {
                if depth >= MAX_DEPTH {
                    return false;
                }
                pending.push((path, depth + 1));
            } else if [
                ".pyc", ".pyo", ".pyw", ".pyd", ".so", ".dll", ".dylib", ".zip", ".egg", ".whl",
                ".pyz", ".pth",
            ]
            .iter()
            .any(|suffix| folded.ends_with(*suffix))
                || (folded.ends_with(".py") && metadata.len() > MAX_MODULE_BYTES)
            {
                // The extra local path must not introduce executable formats
                // the source graph does not read.
                return false;
            }
        }
    }
    true
}

fn plain_import_entry(metadata: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const REPARSE_POINT: u32 = 0x400;
        if metadata.file_attributes() & REPARSE_POINT != 0 {
            return false;
        }
    }
    !metadata.file_type().is_symlink() && (metadata.is_file() || metadata.is_dir())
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
