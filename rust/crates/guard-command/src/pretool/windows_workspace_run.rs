//! One local tool run in a Windows workspace chain: the program it starts,
//! its arguments as the private copy of the root reads them, and what the
//! sink does with its output.
use super::home_bun::{self, HOME_BUN, HOME_BUN_MARK};
use super::{Program, Run, Stderr};
use crate::pretool::contained_wrapper_plan::ContainedOutput;
use crate::pretool::sink_peel::{
    filter_chain, operator, passthrough, python_resolved, stderr_redirect, word, Token,
    CORE_ARGUMENT_REJECT,
};
use std::path::{Component, Path, PathBuf};

/// The bounds a `--max-old-space-size` option may name, in MiB.
const HEAP_MEGABYTES: std::ops::RangeInclusive<u32> = 16..=131_072;
/// Tools whose `node_modules/.bin` shim names a package the planner can run.
const SHIMMED_TOOLS: &[&str] = &["vite", "eslint", "tsc", "prettier"];

pub(super) fn run(
    tokens: &[Token],
    current: &Path,
    root: &Path,
    home: Option<&str>,
) -> Option<Run> {
    let (command, filters) = match tokens.iter().position(|token| operator(token) == Some("|")) {
        Some(index) => (&tokens[..index], Some(&tokens[index + 1..])),
        None => (tokens, None),
    };
    let (words, redirect) = stderr_redirect(command);
    let stages = match filters {
        Some(filters) => Some(filter_chain(filters).ok()?),
        None => None,
    };
    // `2>/dev/null` is the shell's own and is applied by the sink; a merge
    // before a filter is the filter's input, and a bare merge is one stream.
    let stderr = match redirect {
        Some("2>/dev/null") => Stderr::Discard,
        Some("2>&1") => Stderr::Merge,
        _ => Stderr::Keep,
    };
    let merged = stderr == Stderr::Merge;
    let output = stages.map(|stages| output(stages, merged));
    if words.iter().any(|token| token.1) || words.is_empty() {
        return None;
    }
    let words: Vec<&str> = words.iter().map(word).collect();
    if words
        .iter()
        .any(|word| word.chars().any(|c| CORE_ARGUMENT_REJECT.contains(c)))
    {
        return None;
    }
    let (program, rest) = program(&words, current, root, home)?;
    let arguments = rest
        .iter()
        .map(|argument| relative_argument(argument, current, root))
        .collect();
    Some(Run {
        cwd: python_resolved(current, current.to_path_buf()),
        program,
        arguments,
        // The merge belongs to the filter that reads it once there is one.
        stderr: if output.is_some() && merged {
            Stderr::Keep
        } else {
            stderr
        },
        output,
    })
}

/// The output the sink keeps of a run piped through `stages`.
pub(super) fn output(stages: Vec<Vec<String>>, merge_stderr: bool) -> ContainedOutput {
    let bounded = match stages.as_slice() {
        [stage] if stage.len() == 2 && matches!(stage[0].as_str(), "head" | "tail") => Some((
            if stage[0] == "head" { "head" } else { "tail" },
            stage[1].parse().unwrap_or(0),
        )),
        _ => None,
    };
    match bounded {
        Some((kind, count)) => ContainedOutput {
            kind,
            count,
            merge_stderr,
            ..passthrough()
        },
        None => ContainedOutput {
            kind: "pipe",
            merge_stderr,
            stages,
            ..passthrough()
        },
    }
}

fn program<'a>(
    words: &'a [&'a str],
    current: &Path,
    root: &Path,
    home: Option<&str>,
) -> Option<(Program, &'a [&'a str])> {
    let (first, rest) = words.split_first()?;
    if first.strip_prefix(HOME_BUN_MARK) == Some(&HOME_BUN[1..]) {
        let (entry, tail) = rest.split_first()?;
        return Some((
            Program::Bun {
                entry: installed_file(entry, current, root)?,
                runtime: Some(home_bun::runtime(home?)?),
            },
            tail,
        ));
    }
    if bare(first, "node") {
        let mut runtime_arguments = Vec::new();
        let mut rest = rest;
        if let Some((option, tail)) = rest.split_first() {
            if option.starts_with("--") {
                heap_option(option)?;
                runtime_arguments.push((*option).to_owned());
                rest = tail;
            }
        }
        let (entry, tail) = rest.split_first()?;
        return Some((
            Program::Node {
                runtime_arguments,
                entry: installed_file(entry, current, root)?,
            },
            tail,
        ));
    }
    if bare(first, "bun") {
        let (entry, tail) = rest.split_first()?;
        return Some((
            Program::Bun {
                entry: installed_file(entry, current, root)?,
                runtime: None,
            },
            tail,
        ));
    }
    // A package's own shim, spelled by path. npm on Windows writes the shim
    // as a file, while a checkout installed elsewhere can hold the link npm
    // makes on Unix; either way the sink starts the tool's own entry, so the
    // shim is judged by the `node_modules/.bin` it is spelled in.
    if !first.contains(['/', '\\']) {
        return None;
    }
    installed_file(first, current, root)?;
    let spelled = Path::new(first);
    let tool = spelled.file_name()?.to_str()?.to_ascii_lowercase();
    (shim_directory(spelled, current, root)
        && SHIMMED_TOOLS.contains(&tool.as_str())
        && spelled.extension().is_none())
    .then_some((Program::Shim { tool }, rest))
}

/// Whether `spelled` sits directly in a `node_modules/.bin` directory inside
/// `root`, read with the directory resolved and the file name as written. A
/// `node_modules` borrowed through a link counts as the one it is spelled in.
fn shim_directory(spelled: &Path, current: &Path, root: &Path) -> bool {
    let Some(directory) = spelled
        .parent()
        .and_then(|parent| std::fs::canonicalize(current.join(parent)).ok())
    else {
        return false;
    };
    let modules = directory.parent();
    directory.file_name().is_some_and(|name| name == ".bin")
        && modules
            .and_then(Path::file_name)
            .is_some_and(|name| name == "node_modules")
        && (directory.starts_with(root)
            || spelled_modules(spelled, current, root).as_deref() == modules)
}

/// `first` as the shell finds it on `PATH`: the bare name, with or without
/// `.exe`, never a path that would name another program.
pub(super) fn bare(first: &str, name: &str) -> bool {
    let lower = first.to_ascii_lowercase();
    lower == name || lower == format!("{name}.exe")
}

fn heap_option(argument: &str) -> Option<u32> {
    let value = argument.strip_prefix("--max-old-space-size=")?;
    if value.is_empty() || value.len() > 6 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value
        .parse::<u32>()
        .ok()
        .filter(|size| HEAP_MEGABYTES.contains(size))
}

/// A file a word names that lies inside a `node_modules` directory of `root`.
/// A checkout may borrow its `node_modules` from another checkout through a
/// link, as a Git worktree beside its main checkout often does, and the
/// planner stages the linked directory as it does a real one; such a file is
/// read through the `node_modules` the word is spelled in.
fn installed_file(word: &str, current: &Path, root: &Path) -> Option<PathBuf> {
    let file = std::fs::canonicalize(current.join(word)).ok()?;
    if !file.is_file() {
        return None;
    }
    let inside = file.strip_prefix(root).is_ok_and(|inside| {
        inside
            .components()
            .any(|part| matches!(part, Component::Normal(name) if name == "node_modules"))
    });
    (inside
        || spelled_modules(Path::new(word), current, root)
            .is_some_and(|modules| file.starts_with(modules)))
    .then_some(file)
}

/// The resolved `node_modules` directory `spelled` reaches from `current`:
/// the first `node_modules` it names, reached through real directories of
/// `root` with nothing but plain names on the way, and itself a directory of
/// that name wherever its link leads.
fn spelled_modules(spelled: &Path, current: &Path, root: &Path) -> Option<PathBuf> {
    let mut directory = current.to_path_buf();
    for part in spelled.components() {
        match part {
            Component::CurDir => {}
            Component::Normal(name) if name == "node_modules" => {
                let real = std::fs::canonicalize(&directory).ok()? == directory;
                let modules = std::fs::canonicalize(directory.join(name)).ok()?;
                let named = modules
                    .file_name()
                    .is_some_and(|name| name.eq_ignore_ascii_case("node_modules"));
                return (real && directory.starts_with(root) && named && modules.is_dir())
                    .then_some(modules);
            }
            Component::Normal(name) => directory.push(name),
            _ => return None,
        }
    }
    None
}

/// An argument naming a path inside `root` as the path from `current`, which
/// reads the same file in the private copy of the root. Any other argument is
/// returned as written.
fn relative_argument(argument: &str, current: &Path, root: &Path) -> String {
    let (prefix, path) = match argument.split_once('=') {
        Some((option, value)) if option.starts_with('-') => (format!("{option}="), value),
        _ => (String::new(), argument),
    };
    let spelled = Path::new(path);
    if !spelled.is_absolute() {
        return argument.to_owned();
    }
    // `root` is the resolved path, so the argument is resolved the same way;
    // a path that does not exist yet is resolved through its nearest existing
    // parent so both carry the same prefix.
    let named = resolved_with_missing_tail(spelled);
    let Ok(inside) = named.strip_prefix(root) else {
        return argument.to_owned();
    };
    let Ok(from) = current.strip_prefix(root) else {
        return argument.to_owned();
    };
    let mut relative: PathBuf = from.components().map(|_| Component::ParentDir).collect();
    relative.push(inside);
    let text = relative.to_string_lossy().replace('\\', "/");
    format!("{prefix}{}", if text.is_empty() { "." } else { &text })
}

/// `path` resolved, with a tail that does not exist yet appended to its
/// nearest resolved parent. A tail holding `.` or `..` is left as written,
/// because it cannot be shown to stay where it appears to.
fn resolved_with_missing_tail(path: &Path) -> PathBuf {
    if let Ok(found) = std::fs::canonicalize(path) {
        return found;
    }
    let mut tail = Vec::new();
    let mut parent = path;
    while let Some(next) = parent.parent() {
        let Some(name) = parent.file_name() else {
            return path.to_path_buf();
        };
        tail.push(name);
        if let Ok(found) = std::fs::canonicalize(next) {
            let mut resolved = found;
            resolved.extend(tail.iter().rev());
            return resolved;
        }
        parent = next;
    }
    path.to_path_buf()
}
