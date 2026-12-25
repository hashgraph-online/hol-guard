//! A box is chosen for a Python command only when it can read the
//! workspace's installed packages. A command with no sign of using the
//! environment keeps its route: the box hides what it cannot read. A command
//! that enters a repository beside the workspace runs in a box rooted there, so
//! the packages of that repository are the ones asked about.

use super::{PathContext, PreToolDecisionV1};
use crate::restricted_pytest::venv_record::{environments, venv_links_admissible};
use guard_contracts::PreToolResultV1;
use std::path::{Path, PathBuf};

const REVIEW: &str = "native_command_review_required";
const REASON: &str = "HOL Guard requires review because its sandbox cannot read this \
    project's installed packages: they are shared with a package store and are too many, \
    or do not match what was installed.";
/// Programs that start the project's Python, whatever the environment holds.
const PYTHON_TOOLS: [&str; 12] = [
    "py.test", "pytest", "pip", "pip3", "uv", "uvx", "activate", "tox", "nox", "poetry", "pdm",
    "hatch",
];
/// The largest file read for those names, and the most files and bytes one
/// command has read. Past a bound the command may use Python.
const MAX_SCRIPT: u64 = 64 * 1024;
const MAX_SCRIPTS: usize = 32;
const MAX_SCRIPT_BYTES: u64 = 256 * 1024;
/// The most folders one command is followed into. One that names more may use
/// the environment.
const MAX_FOLDERS: usize = 16;

/// Turns a sandbox requirement into the ordinary review.
pub(super) fn review_result(
    result: &mut PreToolResultV1,
    command: Option<&str>,
    context: PathContext<'_>,
) {
    if result.minimum_action == "sandbox-required" && unreadable(command, context) {
        result.decision = "deny".into();
        result.minimum_action = "review".into();
        result.policy_action = "review".into();
        result.explicitly_benign = false;
        result.reason_code = REVIEW.into();
        result.reason = REASON.into();
    }
}

/// [`review_result`] for a command judged without its envelope.
pub(super) fn reviewed_if_unreadable(
    mut decision: PreToolDecisionV1,
    command: &str,
    context: PathContext<'_>,
) -> PreToolDecisionV1 {
    if decision.minimum_action == "sandbox-required" && unreadable(Some(command), context) {
        decision.decision = "deny".into();
        decision.minimum_action = "review".into();
        decision.explicitly_benign = false;
        decision.reason_code = REVIEW.into();
        decision.reason = REASON.into();
    }
    decision
}

fn unreadable(command: Option<&str>, context: PathContext<'_>) -> bool {
    let (Some(command), Some(cwd)) = (command, context.cwd) else {
        return false;
    };
    let cwd = Path::new(cwd);
    let Some(workspace) =
        crate::workspace_roots::workspace_admissible(cwd, context.home_dir.map(Path::new))
    else {
        return false;
    };
    // A box that starts in another repository. A folder that cannot be told, or
    // may not hold a box, is judged as the session's own.
    let home = context.home_dir.map(Path::new);
    let other = home.and_then(|home| {
        let root = crate::contained_box_fit::launch_root(command, &workspace, home)?;
        let root = crate::workspace_roots::workspace_admissible(&root, Some(home))?;
        (root != workspace).then_some(root)
    });
    let (folders, root) = match (other, home) {
        (Some(root), Some(home)) => {
            let (folders, all) = entered_folders(command, &root, home);
            (all.then_some(folders), root)
        }
        // A folder of the session's own project that is not written out adds
        // nothing: the box hides what it cannot read. The others still count,
        // and too many to follow may hide a use of the environment.
        (_, Some(home)) => {
            let (folders, _) = entered_folders(command, cwd, home);
            ((folders.len() <= MAX_FOLDERS).then_some(folders), workspace)
        }
        _ => (Some(vec![cwd.to_path_buf()]), workspace),
    };
    let environments = environments(&root);
    !environments.is_empty()
        && folders.is_none_or(|folders| uses_environment(command, &folders, &environments))
        && !venv_links_admissible(&root)
}

/// The folders a command may start its programs from: `root` and every folder
/// named after a `cd`, a `pushd` or a `-C`. A relative name counts from each
/// folder before it that holds it, because parentheses, a pipe or a second
/// `-C` decide which one the shell is in. The folder of the session is not one
/// of them when the box starts in another project. The flag says whether these are all:
/// not when one is not written out in full, or when they are too many to
/// follow, and then the list holds one more than `MAX_FOLDERS`.
fn entered_folders(command: &str, root: &Path, home: &Path) -> (Vec<PathBuf>, bool) {
    let mut folders = vec![root.to_path_buf()];
    let filled = at_home(command, home);
    let mut all = filled.is_some();
    let command = filled.as_deref().unwrap_or(command);
    let mut change = false;
    let mut end = 0;
    for word in words(command) {
        let start = word.as_ptr() as usize - command.as_ptr() as usize;
        let before = &command[end..start];
        end = start + word.len();
        if matches!(word, "cd" | "pushd" | "-C") {
            change = true;
            continue;
        }
        if word.starts_with('-') || !std::mem::take(&mut change) {
            continue;
        }
        if !written_out(before, word, &command[end..]) {
            all = false;
            continue;
        }
        // Quotes keep `~` as it is: a folder of that name.
        let tilde = before.trim_start().is_empty();
        let named: Vec<PathBuf> = match word.strip_prefix('~').filter(|_| tilde) {
            Some(below) => vec![home.join(below.trim_start_matches('/'))],
            None if word.starts_with('/') => vec![PathBuf::from(word)],
            None => folders
                .iter()
                .map(|place| place.join(word))
                .filter(|folder| folder.is_dir())
                .collect(),
        };
        for folder in named {
            if folders.contains(&folder) {
                continue;
            }
            folders.push(folder);
            if folders.len() > MAX_FOLDERS {
                return (folders, false);
            }
        }
    }
    (folders, all)
}

/// `command` with the two spellings of the home folder's variable filled in,
/// as the shell does. `None` when the home folder has no plain text, or when
/// single quotes open right before the variable and keep it as it is.
fn at_home(command: &str, home: &Path) -> Option<String> {
    if command.contains("'$HOME") || command.contains("'${HOME}") {
        return None;
    }
    let home = home.to_str()?;
    let mut text = command.replace("${HOME}", home);
    let mut from = 0;
    while let Some(at) = text[from..].find("$HOME").map(|at| from + at) {
        let rest = &text[at + "$HOME".len()..];
        from = at + "$HOME".len();
        if !rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
            text.replace_range(at..from, home);
            from = at + home.len();
        }
    }
    Some(text)
}

/// Whether `word`, the target of a folder change, is all of what the shell
/// reads there: plain text, alone or in one pair of quotes. A variable, a
/// pattern, an escape or a name with a space in it leads somewhere that
/// `word` does not say.
fn written_out(before: &str, word: &str, after: &str) -> bool {
    let quote = before.trim_start();
    let closed = match quote {
        "" => after,
        "\"" | "'" => match after.strip_prefix(quote) {
            Some(rest) => rest,
            None => return false,
        },
        _ => return false,
    };
    // Without quotes, `~+`, `~-` and `~name` are other folders than the home
    // folder.
    let tilde = quote.is_empty()
        && word
            .strip_prefix('~')
            .is_some_and(|rest| !rest.is_empty() && !rest.starts_with('/'));
    !tilde
        && !word.contains(['\\', '*', '?'])
        && closed
            .chars()
            .next()
            .is_none_or(|c| c.is_whitespace() || ";&|<>()".contains(c))
}

/// Whether `command`, or a script or task file it names in one of `folders`,
/// names Python, a program of one of `environments`, or one of their folders.
fn uses_environment(command: &str, folders: &[PathBuf], environments: &[PathBuf]) -> bool {
    let mut files = Vec::new();
    for word in words(command) {
        if names_python(word, environments) {
            return true;
        }
        let tasks: &[&str] = match word {
            "make" | "gmake" => &["Makefile", "makefile", "GNUmakefile"],
            "npm" | "pnpm" | "yarn" | "bun" => &["package.json"],
            "just" => &["justfile", "Justfile"],
            "task" => &["Taskfile.yml", "Taskfile.yaml"],
            _ => &[],
        };
        for folder in folders {
            files.extend(tasks.iter().map(|name| folder.join(name)));
            files.push(folder.join(word));
        }
    }
    let (mut read, mut bytes) = (0usize, 0u64);
    for file in files {
        let Ok(metadata) = std::fs::metadata(&file) else {
            continue;
        };
        if !metadata.is_file() {
            continue;
        }
        if metadata.len() > MAX_SCRIPT {
            // A large data file is not run; a large script or task file is.
            if is_script(&file) {
                return true;
            }
            continue;
        }
        read += 1;
        bytes += metadata.len();
        if read > MAX_SCRIPTS || bytes > MAX_SCRIPT_BYTES {
            return true;
        }
        let Ok(text) = std::fs::read_to_string(&file) else {
            continue;
        };
        if words(&text).any(|word| names_python(word, environments)) {
            return true;
        }
    }
    false
}

/// Whether `file` is one a command runs: a task file, a shell script or
/// anything starting with `#!`.
fn is_script(file: &Path) -> bool {
    let name = file
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    let extension = file.extension().and_then(|end| end.to_str()).unwrap_or("");
    matches!(
        name,
        "Makefile" | "makefile" | "GNUmakefile" | "package.json" | "justfile" | "Justfile"
    ) || name.starts_with("Taskfile.")
        || matches!(extension, "sh" | "bash" | "zsh" | "mk")
        || std::fs::File::open(file).is_ok_and(|mut opened| {
            let mut start = [0u8; 2];
            std::io::Read::read_exact(&mut opened, &mut start).is_ok() && &start == b"#!"
        })
}

fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| c.is_whitespace() || ";&|()<>\"'`${}=,:[]".contains(c))
        .filter(|word| !word.is_empty())
}

fn names_python(word: &str, environments: &[PathBuf]) -> bool {
    let name = word.rsplit('/').next().unwrap_or(word);
    if name.starts_with("python") || name.ends_with(".py") || PYTHON_TOOLS.contains(&name) {
        return true;
    }
    environments.iter().any(|environment| {
        let folder = environment.file_name().and_then(|folder| folder.to_str());
        folder.is_some_and(|folder| word.split('/').any(|part| part == folder))
            || (!name.is_empty()
                && !name.starts_with('.')
                && environment.join("bin").join(name).is_file())
    })
}

#[cfg(test)]
#[path = "venv_links_tests.rs"]
mod tests;
