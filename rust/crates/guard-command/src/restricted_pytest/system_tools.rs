//! The system text tools a contained test run may start.
//!
//! A contained pytest execs only the programs its plan names. A test that
//! shells out to an ordinary text tool, such as an editor test that runs
//! `sed -i` through `sh`, then fails with "No such file or directory" inside
//! the sandbox while it passes outside it, and the agent spends turns chasing
//! a failure its own change did not cause.
//!
//! The tools named here only read, filter and rewrite text, which the
//! interpreter the plan already runs can do itself, so starting one gives the
//! run no capability it lacked. The sandbox still decides what each tool may
//! read and write, denies the network, and denies every program the plan does
//! not name. Each tool is taken from the system's own program directories,
//! never the caller's search path, and only when it is a regular file owned
//! by root that nobody else can change and that carries no set-user or
//! set-group bit. A tool missing or failing any check is left out, and the
//! test sees the same failure it saw before.
use super::*;

/// Programs that only read, filter or rewrite text. Nothing here opens a
/// network connection, changes credentials or starts an arbitrary program
/// by design; `sh` and `bash` can start only what the plan already names.
const TEXT_TOOLS: &[&str] = &[
    "sh", "bash", "dash", "sed", "grep", "awk", "cat", "diff", "cmp", "head", "tail", "sort",
    "uniq", "wc", "tr", "cut", "echo", "printf", "true", "false", "ls",
];

/// Where the system keeps its own programs. Never the caller's search path,
/// which can put a directory the caller writes ahead of these.
const SYSTEM_PROGRAM_DIRECTORIES: &[&str] = &["/bin", "/usr/bin"];

/// `allowed` with each trusted system text tool added after it.
pub(super) fn with_text_tools(mut allowed: Vec<PathBuf>, workspace: &Path) -> Vec<PathBuf> {
    for tool in text_tools(workspace, SYSTEM_PROGRAM_DIRECTORIES) {
        if !allowed.contains(&tool) {
            allowed.push(tool);
        }
    }
    allowed
}

/// Each trusted text tool found below `directories`, by the path a test
/// names it with. A tool whose path is a symlink is added both as spelled
/// and as the file it resolves to, so `/bin/sh` and the shell behind it both
/// start.
pub(super) fn text_tools(workspace: &Path, directories: &[&str]) -> Vec<PathBuf> {
    let mut tools = Vec::new();
    for directory in directories {
        for name in TEXT_TOOLS {
            let spelled = Path::new(directory).join(name);
            let Some(resolved) = trusted_tool(&spelled, workspace) else {
                continue;
            };
            for path in [spelled, resolved] {
                if !tools.contains(&path) {
                    tools.push(path);
                }
            }
        }
    }
    tools
}

/// Where a resolved text tool may live: the trusted program roots, plus
/// `/usr/lib`, where some distributions keep a multi-call core utilities
/// binary that `/usr/bin/cat` and its siblings link to.
const TOOL_ROOTS: &[&str] = &["/usr/lib"];

/// Most links a tool's path may pass through, which covers Debian's
/// `/usr/bin/awk` -> `/etc/alternatives/awk` -> `/usr/bin/mawk`.
const MAX_LINKS: usize = 8;

/// The file `spelled` resolves to, when it is a tool the run may start.
fn trusted_tool(spelled: &Path, workspace: &Path) -> Option<PathBuf> {
    if spelled.symlink_metadata().is_err()
        || super::developer_shim::forwarded_tool(spelled).is_some()
        || !sealed_links(spelled)
    {
        return None;
    }
    let resolved = spelled.canonicalize().ok()?;
    if path_is_within_lexically(&resolved, workspace)
        || !(path_is_within_any(&resolved, &TRUSTED_EXECUTABLE_ROOTS)
            || TOOL_ROOTS.iter().any(|root| resolved.starts_with(root)))
        || !sealed_program(&resolved)
    {
        return None;
    }
    Some(resolved)
}

/// Whether every link from `spelled` to its file is owned by root and sits
/// in a directory only root can change, so nobody else can point the tool's
/// name at another program. The chain may pass through a directory such as
/// `/etc/alternatives`, which is outside the program roots but just as
/// sealed.
#[cfg(unix)]
fn sealed_links(spelled: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let mut current = spelled.to_path_buf();
    for _ in 0..=MAX_LINKS {
        let Ok(metadata) = current.symlink_metadata() else {
            return false;
        };
        if !metadata.file_type().is_symlink() {
            return true;
        }
        let Some(parent) = current.parent() else {
            return false;
        };
        let Ok(target) = std::fs::read_link(&current) else {
            return false;
        };
        if metadata.uid() != 0 || !sealed_directory(parent) {
            return false;
        }
        current = parent.join(target);
    }
    false
}

#[cfg(not(unix))]
fn sealed_links(_spelled: &Path) -> bool {
    false
}

/// Whether `directory` and every directory above it are owned by root and
/// writable by nobody else.
#[cfg(unix)]
fn sealed_directory(directory: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(resolved) = directory.canonicalize() else {
        return false;
    };
    resolved.ancestors().all(|ancestor| {
        ancestor
            .metadata()
            .is_ok_and(|metadata| metadata.uid() == 0 && metadata.mode() & 0o022 == 0)
    })
}

/// A regular, executable file owned by root that only root can change, with
/// no set-user or set-group bit, in a directory only root can change.
#[cfg(unix)]
fn sealed_program(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(metadata) = path.metadata() else {
        return false;
    };
    metadata.is_file()
        && metadata.uid() == 0
        && metadata.mode() & 0o6022 == 0
        && metadata.mode() & 0o111 != 0
        && path.parent().is_some_and(sealed_directory)
}

#[cfg(not(unix))]
fn sealed_program(_path: &Path) -> bool {
    false
}
