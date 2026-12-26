//! A redirect into the temporary folder that belongs to the user alone: Git
//! Bash's `/tmp` on Windows, and `$TMPDIR` on a Mac.

use crate::pretool::chain_temporary::temporary_file_target;
use crate::pretool::PathContext;

/// The profile's own `AppData\Local\Temp`, located from the canonical home.
#[cfg(windows)]
pub(super) fn allowed(target: &str, context: PathContext<'_>) -> bool {
    temporary_file_target(target, context.home_dir, context.cwd)
}

/// A file in the folder macOS makes for each user, present or made by an
/// earlier step. The folders other users share, `/var/tmp` among them, are not
/// it. `/var` is the system's own link; any link below the user folders could
/// be pointed elsewhere, so none is followed. Truncating an existing program
/// replaces what a later step may run, so that still asks.
#[cfg(target_os = "macos")]
pub(super) fn allowed(target: &str, context: PathContext<'_>) -> bool {
    use crate::pretool::curl_reads::output_targets::existing_executable;
    use crate::pretool::safe_writes::temporary_directories::new_temporary_file;
    use std::path::Path;

    let path = Path::new(target);
    let base = Path::new("/private/var/folders");
    let Ok(rest) = path
        .strip_prefix(base)
        .or_else(|_| path.strip_prefix("/var/folders"))
    else {
        return false;
    };
    super::targets::no_symlink_components(base, rest)
        && !existing_executable(target, context.cwd)
        && (temporary_file_target(target, context.home_dir, context.cwd)
            || new_temporary_file(target, context))
}
