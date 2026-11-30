//! Whether the environment and the executable a Git read would use are the
//! ones this host trusts, kept apart from the configuration screens so each
//! file answers one question.

use std::fs;
use std::path::{Path, PathBuf};

pub(in crate::pretool) fn clean_environment(
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    home: &Path,
    cwd: &Path,
) -> bool {
    let names = match execution_environment {
        Some(context) => {
            let declares_xdg = context
                .environment_names
                .iter()
                .any(|name| name.eq_ignore_ascii_case("XDG_CONFIG_HOME"));
            if declares_xdg != context.xdg_config_home.is_some() {
                return false;
            }
            let declares_no_system = context
                .environment_names
                .iter()
                .any(|name| name.eq_ignore_ascii_case("GIT_CONFIG_NOSYSTEM"));
            if declares_no_system != context.git_config_no_system {
                return false;
            }
            if !context.has_valid_shape()
                || context
                    .library_search_paths
                    .keys()
                    .any(|name| !context.environment_names.contains(name))
            {
                return false;
            }
            context.environment_names.clone()
        }
        None => std::env::vars_os()
            .filter(|(_, value)| !value.is_empty())
            .map(|(name, _)| name.to_string_lossy().into_owned())
            .collect(),
    };
    !names.iter().any(|name| {
        // A search path the platform's loader never reads is inert (the Unix
        // ones on Windows, LD_LIBRARY_PATH on macOS). Otherwise a search path
        // the hook stamped is checked entry by entry; every other loader
        // variable, including injection, stays a refusal.
        if crate::pretool::trusted_location::inert_loader_search_path(name, std::env::consts::OS)
            || execution_environment.is_some_and(|context| {
                context.library_search_paths.get(name).is_some_and(|value| {
                    crate::pretool::trusted_location::trusted_library_search_path(value, home, cwd)
                })
            })
        {
            return false;
        }
        // Entries the hook judged to change only how Git quotes paths, as the
        // `core.quotePath` entry editors export in every terminal.
        if execution_environment.is_some_and(|context| context.git_config_environment_inert)
            && guard_contracts::git_config_count_entry(name)
        {
            return false;
        }
        let key = name.to_ascii_uppercase();
        key.starts_with("GIT_TRACE")
            || key.starts_with("DYLD_")
            || key.starts_with("LD_")
            || (key.starts_with("GIT_CONFIG")
                && !(key == "GIT_CONFIG_NOSYSTEM"
                    && execution_environment.is_some_and(|context| context.git_config_no_system)))
            || matches!(
                key.as_str(),
                "GIT_DIR"
                    | "GIT_EXTERNAL_DIFF"
                    | "GIT_COMMON_DIR"
                    | "GIT_INDEX_FILE"
                    | "GIT_OBJECT_DIRECTORY"
                    | "GIT_ALTERNATE_OBJECT_DIRECTORIES"
                    | "GIT_NAMESPACE"
                    | "GIT_REPLACE_REF_BASE"
                    | "GIT_SHALLOW_FILE"
                    | "GIT_WORK_TREE"
                    | "GIT_EXEC_PATH"
                    | "GIT_DISCOVERY_ACROSS_FILESYSTEM"
                    | "LD_PRELOAD"
                    | "LD_LIBRARY_PATH"
                    | "DYLD_INSERT_LIBRARIES"
                    | "DYLD_LIBRARY_PATH"
            )
    })
}

/// Whether the Git a segment names runs, from this home and working
/// directory, as a binary in a trusted install location under an environment
/// that leaves its setup alone. A read that needs no configuration probe
/// still runs whatever the search path finds first, and the probe is also
/// where the environment was screened: `GIT_DIR` hands Git a repository
/// where the route found none, and a loader variable reaches even a trusted
/// binary, so both questions are asked here instead. The route expanded `~`
/// against the declared home, so a shell with another home would send Git
/// somewhere the route never looked; the probe refuses that case too.
pub(in crate::pretool) fn trusted_launch(
    executable: &str,
    context: crate::pretool::PathContext<'_>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> bool {
    let (Some(declared_home), Some(cwd)) = (context.home_dir, context.cwd) else {
        return false;
    };
    let (Ok(home), Ok(cwd)) = (fs::canonicalize(declared_home), fs::canonicalize(cwd)) else {
        return false;
    };
    let shell_home = execution_environment
        .and_then(|context| context.home.as_deref())
        .unwrap_or(declared_home);
    if fs::canonicalize(shell_home).ok().as_deref() != Some(home.as_path()) {
        return false;
    }
    home.is_dir()
        && cwd.is_dir()
        && clean_environment(execution_environment, &home, &cwd)
        && trusted_command(executable, &home, &cwd, execution_environment).is_some()
}

pub(in crate::pretool) fn trusted_command(
    executable: &str,
    home: &Path,
    cwd: &Path,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> Option<PathBuf> {
    let supplied = Path::new(executable);
    if process_relative(supplied) {
        return None;
    }
    let path = if supplied.components().count() > 1 {
        fs::canonicalize(if supplied.is_absolute() {
            supplied.to_path_buf()
        } else {
            cwd.join(supplied)
        })
        .ok()?
    } else {
        let mut found = None;
        let path = execution_environment
            .map(|context| std::ffi::OsString::from(&context.path))
            .or_else(|| std::env::var_os("PATH"))?;
        for directory in std::env::split_paths(&path) {
            // Git for Windows skips a blank entry from a doubled or trailing
            // `;` when it looks a program up, so it names no directory there.
            if cfg!(windows) && directory.as_os_str().is_empty() {
                continue;
            }
            // A directory the kernel resolves per process names one place
            // for the hook and another for a Git run from elsewhere.
            if process_relative(&directory) {
                return None;
            }
            let directory = if directory.is_absolute() {
                directory
            } else {
                cwd.join(directory)
            };
            // Git for Windows tries `name.exe` and then the bare `name`, a
            // script, in each directory, so the first of either is the one
            // it starts.
            let names = if cfg!(windows) && supplied.extension().is_none() {
                vec![format!("{executable}.exe"), executable.to_owned()]
            } else {
                vec![executable.to_owned()]
            };
            if let Some(candidate) = names
                .into_iter()
                .map(|name| directory.join(name))
                .find(|candidate| candidate.is_file())
            {
                found = Some(fs::canonicalize(candidate).ok()?);
                break;
            }
        }
        found?
    };
    let shim = crate::pretool::git_session_probe::apple_developer_tools::selection_overridden(
        &path,
        execution_environment,
    );
    (!shim && crate::pretool::trusted_location::trusted_location(&path, home, cwd)).then_some(path)
}

/// A path the kernel resolves against the process that opens it, such as
/// `/proc/self/cwd/...` or `/dev/fd/...`, names one file for the hook and
/// another for a Git that runs from a different directory, so what the hook
/// canonicalizes proves nothing about what Git starts.
pub(in crate::pretool) fn process_relative(path: &Path) -> bool {
    let mut components = path.components();
    if components.next() != Some(std::path::Component::RootDir) {
        return false;
    }
    match components.next().and_then(|part| part.as_os_str().to_str()) {
        Some("proc") => true,
        Some("dev") => matches!(
            components.next().and_then(|part| part.as_os_str().to_str()),
            Some("fd" | "stdin" | "stdout" | "stderr")
        ),
        _ => false,
    }
}
