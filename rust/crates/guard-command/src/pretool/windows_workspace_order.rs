//! Whether one private copy gives a list the answer the live folder would.
//!
//! The hook judges a list once, from the live files, and then every step works
//! on a copy at another path that earlier steps have already changed. A list
//! that would notice keeps its review:
//!
//! - an argument that names a place by its full or its short name, which is
//!   the live one or none at all;
//! - a `cd` into a folder an earlier step moved or removed, or a program
//!   started in one;
//! - a Python program started after an earlier step changed Python code, which
//!   may no longer be the code that was judged.
use super::super::workspace_contained::entry::budget;
use super::files::FileStep;
use super::{Action, Chain, Program, Run};
use std::path::{Path, PathBuf};

/// The most entries looked at for Python code in the folders a step carries.
const MAX_ENTRIES: usize = 4096;
/// What Python loads code from.
const CODE: [&str; 6] = ["py", "pyc", "pyd", "pyw", "pth", "zip"];

/// Whether every step of `chain` may run in one copy, in its order.
pub fn one_copy_runs(chain: &Chain) -> bool {
    let mut gone: Vec<String> = Vec::new();
    let mut code_changed = false;
    for step in &chain.steps {
        match &step.action {
            Action::Enter { directory, .. } => {
                let directory = folded(directory);
                if gone.iter().any(|path| below(&directory, path)) {
                    return false;
                }
            }
            Action::Run(run) => {
                let cwd = folded(&run.cwd);
                if names_a_live_place(run)
                    || (code_changed && starts_python(run))
                    || gone.iter().any(|path| below(&cwd, path))
                {
                    return false;
                }
                code_changed |= run.redirect.as_deref().is_some_and(named_code);
            }
            Action::Remove { paths, .. } => {
                gone.extend(paths.iter().map(|path| folded(path)));
                code_changed |= paths.iter().any(|path| carries_code(path, false));
            }
            Action::Files(files) => {
                if let FileStep::Move { from, .. } = files {
                    gone.extend(from.iter().map(|path| folded(path)));
                }
                code_changed |= changes_code(files);
            }
            _ => {}
        }
    }
    true
}

fn folded(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/").to_lowercase()
}

/// Whether `path` is `folder` or lies in it, both [`folded`].
fn below(path: &str, folder: &str) -> bool {
    path.strip_prefix(folder)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn starts_python(run: &Run) -> bool {
    matches!(
        run.program,
        Program::Python { .. } | Program::PythonScript { .. } | Program::PythonModule { .. }
    )
}

fn changes_code(step: &FileStep) -> bool {
    let carried = |from: &[PathBuf], to: &Path| {
        named_code(to) || from.iter().any(|path| carries_code(path, true))
    };
    match step {
        // A folder alone holds no code.
        FileStep::Mkdir { .. } => false,
        FileStep::Touch { paths } => paths.iter().any(|path| named_code(path)),
        FileStep::Write { to, .. } => named_code(to),
        FileStep::Copy { from, to, .. } | FileStep::Move { from, to, .. } => carried(from, to),
    }
}

fn named_code(path: &Path) -> bool {
    path.extension()
        .is_some_and(|extension| CODE.iter().any(|code| extension.eq_ignore_ascii_case(code)))
}

/// Whether `path` is Python code or a folder that holds some. `missing` is the
/// answer for a path that is not there yet: an earlier step may make it.
fn carries_code(path: &Path, missing: bool) -> bool {
    if named_code(path) {
        return true;
    }
    let Ok(found) = std::fs::symlink_metadata(path) else {
        return missing;
    };
    let mut pending: Vec<PathBuf> = found.is_dir().then(|| path.into()).into_iter().collect();
    let mut seen = 0usize;
    while let Some(folder) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            return true;
        };
        for entry in entries {
            seen += 1;
            let Ok(entry) = entry else {
                return true;
            };
            let child = entry.path();
            if seen > MAX_ENTRIES || budget::spent() || named_code(&child) {
                return true;
            }
            if entry.file_type().map_or(true, |kind| kind.is_dir()) {
                pending.push(child);
            }
        }
    }
    false
}

/// Whether the command text hands a program a place outside its copy. What a
/// program's own files name is not read here; the sandbox denies those.
fn names_a_live_place(run: &Run) -> bool {
    let live = match &run.program {
        // A read keeps its own rules for the words it takes.
        Program::Reader { .. } => return false,
        Program::Python { source, .. } => source_names_a_live_place(source),
        _ => false,
    };
    live || run.arguments.iter().any(|word| {
        word.starts_with(['/', '\\'])
            || ["=/", "=\\"].iter().any(|start| word.contains(start))
            || drive_path(word, true)
            || short_name(word)
    })
}

fn source_names_a_live_place(source: &str) -> bool {
    let bytes = source.as_bytes();
    drive_path(source, false)
        || bytes.windows(3).any(|part| {
            matches!(part[0], b'"' | b'\'')
                && part[1] == b'/'
                && (part[2].is_ascii_alphanumeric() || matches!(part[2], b'_' | b'.'))
        })
        // `"\\\\server"`, or the same in a raw text.
        || ["\"\\\\\\\\", "'\\\\\\\\", "r\"\\\\", "r'\\\\"]
            .iter()
            .any(|start| source.contains(start))
}

/// Whether `text` holds `C:/` or `C:\`. The `s://` of an address is not one.
/// In a program's source `name:\n` is not one either, so there a `\` counts
/// only after a letter that stands alone. In a `word` it always does.
fn drive_path(text: &str, word: bool) -> bool {
    let bytes = text.as_bytes();
    bytes.windows(3).enumerate().any(|(start, part)| {
        let alone = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
        part[0].is_ascii_alphabetic()
            && part[1] == b':'
            && match part[2] {
                b'/' => alone || bytes.get(start + 3) != Some(&b'/'),
                b'\\' => alone || word,
                _ => false,
            }
    })
}

/// Whether `word` holds an 8.3 name such as `LONGNA~1`, which the copy may
/// give to another entry.
fn short_name(word: &str) -> bool {
    word.as_bytes()
        .windows(2)
        .any(|pair| pair[0] == b'~' && pair[1].is_ascii_digit())
}

#[cfg(test)]
#[path = "windows_workspace_order_tests.rs"]
mod tests;
