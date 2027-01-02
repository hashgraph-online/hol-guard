//! A script outside the workspace that the sandbox may read, and only it.
//!
//! Agents routinely write a scratch script to a temporary directory and run
//! it. Such a launch is workspace work once its source is read and found to
//! need neither the network nor a credential store: the sandbox still bounds
//! every effect, and it is granted read access to that one file. The grant is
//! never a directory, never a symbolic link, and never a path the secret-path
//! screen names or that sits below a hidden directory, apart from a tool
//! folder directly below home that the read screen already opens.

use crate::CommandSegmentV1;
use std::path::{Component, Path, PathBuf};

use super::super::script_content::{self, Language};

#[path = "workspace_contained_script_home.rs"]
mod home;
pub(crate) use home::with_session_home;
pub(in crate::pretool) use home::SessionHome;

/// Scripts this large are not read whole, so they are not granted.
const MAX_SCRIPT_BYTES: u64 = 256 * 1024;

/// The operand and canonical file of the script `segment` launches when it
/// lies outside `workspace` and qualifies for a bounded read grant.
pub(super) fn outside_script(
    segment: &CommandSegmentV1,
    workspace: &Path,
) -> Option<(String, PathBuf)> {
    if let Some(found) = outside_shell_script(segment, workspace) {
        return Some(found);
    }
    let (language, operand) = script_content::launched_script(segment)?;
    let canonical = grantable(language, operand, workspace)?;
    script_content::clean_within(language, &canonical, workspace)
        .then(|| (operand.to_owned(), canonical))
}

#[cfg(test)]
thread_local! {
    pub(super) static SINK_OFF: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether the runtime's sink is switched off. Guard's own launcher then runs
/// every sandbox call, and of the files outside the workspace it takes one
/// Python or JavaScript script, so a shell script or a data file is not
/// granted and the command keeps its review. The Windows launcher takes both.
pub(super) fn runtime_sink_off() -> bool {
    #[cfg(test)]
    if SINK_OFF.with(std::cell::Cell::get) {
        return true;
    }
    crate::contained_entry::entry_needs_runtime_sink(
        std::env::var_os(crate::contained_entry::RUNTIME_SINK_SWITCH).as_deref(),
    )
}

/// The operand and canonical file of the shell script `sh`, `bash` or
/// `dash` runs when it lies outside `workspace` and qualifies for the same
/// bounded read grant a Python or Node script gets.
///
/// The script is the shell's first operand, after nothing but the plain flags
/// agents add for strict mode (`-e`, `-u`, `-x`, `-o pipefail`). Every other
/// option is refused: `-c` and `-s` take the program from elsewhere, and `-i`,
/// `-l` or `--rcfile` read start-up files this check does not hold. zsh reads
/// `.zshenv` before any script, so it is not opened at all. The script must
/// name no network client and no credential store; inside the sandbox it then
/// reaches only what a script in the workspace could.
fn outside_shell_script(segment: &CommandSegmentV1, workspace: &Path) -> Option<(String, PathBuf)> {
    if runtime_sink_off() {
        return None;
    }
    let operand = shell_operand(segment)?;
    let extension = Path::new(operand).extension()?.to_str()?;
    if !matches!(extension, "sh" | "bash") {
        return None;
    }
    let canonical = grantable_file(operand, workspace)
        .or_else(|| home::home_tool_script(operand, workspace))?;
    // Read once through the descriptor checks: no link, a regular file, at
    // most the grant's size, so a file swapped in after the metadata check
    // can neither block this read nor exceed the bound.
    let read = guard_secure_fs::read_bounded(&canonical, MAX_SCRIPT_BYTES as usize).ok()?;
    let text = std::str::from_utf8(&read.bytes).ok()?;
    (script_content::fed::shell_source_clean(text, super::NETWORK_CLIENTS)
        && !super::credential_names::script_patterns_reach_credential(text, workspace))
    .then(|| (operand.to_owned(), canonical))
}

/// The script operand of a `sh`, `bash` or `dash` launch with nothing but
/// plain strict-mode flags before it.
pub(super) fn shell_operand(segment: &CommandSegmentV1) -> Option<&str> {
    let shell = super::super::executable_basename(segment.executable.as_deref()?);
    if !matches!(shell, "sh" | "bash" | "dash") {
        return None;
    }
    let mut arguments = segment.arguments.iter();
    let operand = loop {
        let argument = arguments.next()?;
        match argument.as_str() {
            "-o" if arguments.next().is_some_and(|value| value == "pipefail") => {}
            "--" => break arguments.next()?.as_str(),
            flag if flag.len() > 1
                && flag.strip_prefix('-').is_some_and(|letters| {
                    letters.bytes().all(|letter| b"euxv".contains(&letter))
                }) => {}
            flag if flag.starts_with(['-', '+']) => return None,
            script => break script,
        }
    };
    Some(operand)
}

/// The operand and canonical file of the message file `git commit -F <file>`
/// or `git commit --file <file>` reads when it lies outside `workspace`.
///
/// Agents write a long message to a temporary file and commit with it. Git
/// reads that file only as message text, so the sandbox may read it on the
/// same terms as a scratch script: one plain file, never a directory, a link,
/// a hidden path or one the secret-path screen names. The file must also sit
/// in a system temporary directory: a message read from anywhere else, such
/// as a document in the home folder, would enter the repository's history
/// without review. `-F -` reads standard input and names no file.
pub(super) fn outside_message_file(
    segment: &CommandSegmentV1,
    workspace: &Path,
) -> Option<(String, PathBuf)> {
    outside_message_file_within(segment, workspace, &temp_roots())
}

/// The system temporary directories a commit message file may come from,
/// resolved through the macOS `/private` root link. `TMPDIR` is not trusted
/// here: a caller could point it at the home folder.
fn temp_roots() -> Vec<PathBuf> {
    ["/tmp", "/var/tmp", "/var/folders"]
        .into_iter()
        .filter_map(|root| std::fs::canonicalize(root).ok())
        .collect()
}

fn outside_message_file_within(
    segment: &CommandSegmentV1,
    workspace: &Path,
    temp_roots: &[PathBuf],
) -> Option<(String, PathBuf)> {
    let executable = segment.executable.as_deref()?;
    if super::super::executable_basename(executable) != "git" {
        return None;
    }
    let [commit, rest @ ..] = segment.arguments.as_slice() else {
        return None;
    };
    if commit != "commit" {
        return None;
    }
    let mut operands = rest
        .windows(2)
        .filter(|pair| pair[0] == "-F" || pair[0] == "--file")
        .map(|pair| pair[1].as_str());
    let operand = operands.next()?;
    if operands.next().is_some() || operand == "-" {
        return None;
    }
    let canonical = grantable_file(operand, workspace)?;
    temp_roots
        .iter()
        .any(|root| canonical.starts_with(root) && canonical != *root)
        .then(|| (operand.to_owned(), canonical))
}

fn grantable(language: Language, operand: &str, workspace: &Path) -> Option<PathBuf> {
    let extension = Path::new(operand).extension()?.to_str()?;
    if language == Language::Python && extension != "py" {
        return None;
    }
    grantable_file(operand, workspace).or_else(|| home::home_tool_script(operand, workspace))
}

fn grantable_file(operand: &str, workspace: &Path) -> Option<PathBuf> {
    grantable_within(operand, workspace, MAX_SCRIPT_BYTES)
}

/// The canonical file behind `operand` when the sandbox may read it as data
/// a granted script is handed. The screen is the script's own, except that
/// data is never read here, so its size is not bounded.
pub(super) fn grantable_data(operand: &str, workspace: &Path) -> Option<PathBuf> {
    // A script handed a source file may load or run it, and no check read it.
    // Every dotted part after the first counts, so a versioned library
    // (`libx.so.1`) or a source file with a suffix after it stays code.
    let code = Path::new(operand)
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            name.split('.')
                .skip(1)
                .any(|part| CODE_EXTENSIONS.contains(&part.to_ascii_lowercase().as_str()))
        });
    if code {
        return None;
    }
    grantable_within(operand, workspace, u64::MAX)
}

/// Files a handed-over operand may not be: each one is code a script could run.
const CODE_EXTENSIONS: &[&str] = &[
    "py", "pyc", "pyw", "js", "mjs", "cjs", "ts", "mts", "cts", "jsx", "tsx", "sh", "bash", "zsh",
    "fish", "rb", "pl", "pm", "php", "lua", "r", "jl", "so", "dylib", "dll", "node", "wasm", "exe",
    "jar", "class", "pyz",
];

fn grantable_within(operand: &str, workspace: &Path, max_bytes: u64) -> Option<PathBuf> {
    if operand.contains(['$', '~', '`', '*', '?', '[', '\\', '\n']) {
        return None;
    }
    let lexical = Path::new(operand);
    if !lexical.is_absolute()
        || lexical.starts_with(workspace)
        || lexical.components().any(|component| match component {
            Component::ParentDir | Component::CurDir => true,
            Component::Normal(name) => name.to_str().is_none_or(|name| name.starts_with('.')),
            _ => false,
        })
    {
        return None;
    }
    // The leaf itself may not be a link: a swap after the check would point
    // the grant's name at another file.
    let metadata = std::fs::symlink_metadata(lexical).ok()?;
    if !metadata.file_type().is_file() || metadata.len() > max_bytes {
        return None;
    }
    // A second name for the file could be a credential's own; the screen
    // below reads only the names it was given.
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::nlink(&metadata) != 1 {
        return None;
    }
    let canonical = std::fs::canonicalize(lexical).ok()?;
    if canonical.starts_with(workspace)
        || !same_location(lexical, &canonical)
        || crate::secret_path_probe::is_request_secret_path(operand, Some(workspace), None)
        || crate::secret_path_probe::is_request_secret_path(
            canonical.to_str()?,
            Some(workspace),
            None,
        )
    {
        return None;
    }
    Some(canonical)
}

/// The lexical path names the canonical file directly, or through the one
/// root link macOS keeps for `/tmp`, `/var` and `/etc`. Any other redirected
/// directory could send the script's name somewhere the grant does not cover.
fn same_location(lexical: &Path, canonical: &Path) -> bool {
    lexical == canonical
        || Path::new("/private").join(lexical.strip_prefix("/").unwrap_or(lexical)) == canonical
}

#[cfg(all(test, unix))]
#[path = "workspace_contained_script_tests.rs"]
mod tests;
