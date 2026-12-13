//! Metadata of a Python virtual environment's interpreter link, such as
//! `ls -l .venv/bin/python` or `test -x .venv/bin/python`.
//!
//! `python -m venv` and `uv venv` write `bin/python` as a link to the
//! interpreter the environment was made from. That interpreter lives outside
//! the project, most often in a hidden install tree such as
//! `~/.local/share/uv/python/<build>/bin` or `~/.pyenv/versions/<v>/bin`, so
//! the ordinary read screens, which judge the resolved path, held a check of
//! whether a project has its environment while the same check of
//! `.venv/bin/pytest`, a regular file, passed.
//!
//! A listing or a file predicate prints names and metadata, never content.
//! The directory must be a real virtual environment: a plain directory with a
//! regular `pyvenv.cfg`, below a root the directory read screens accept. The
//! named child must be visible and plainly named. It may be absent, a regular
//! file, or a link to a regular file that stays inside the environment, is
//! named as a Python interpreter, is an installed program in a tool's bin
//! directory, or clears every read screen.

use std::path::{Component, Path, PathBuf};

fn operand_path(value: &str, context: crate::pretool::PathContext<'_>) -> Option<PathBuf> {
    if value.is_empty()
        || value.len() > 4096
        || value.starts_with('-')
        || value.contains([
            '$', '`', '|', ';', '&', '<', '>', '\n', '\r', '\0', '\\', '*', '?', '[', ']', '{', '}',
        ])
        || value.split('/').any(|part| part == "." || part == "..")
        // The shell expands a leading tilde from its own HOME, so the proof
        // must judge the same home.
        || (value.starts_with('~') && !context.shell_home_matches)
        || !crate::pretool::safe_reads::verified_path_context(context.home_dir, context.cwd)
    {
        return None;
    }
    let expanded = crate::pretool::read_paths::expand_home_read_path(value, context.home_dir)
        .unwrap_or_else(|| value.to_owned());
    if Path::new(&expanded).is_absolute() {
        return Some(PathBuf::from(expanded));
    }
    if value.starts_with('~') {
        return None;
    }
    let cwd = context.cwd?;
    let cwd = crate::pretool::read_paths::expand_home_read_path(cwd, context.home_dir)
        .unwrap_or_else(|| cwd.to_owned());
    Some(Path::new(&cwd).join(expanded))
}

/// A program named as a Python interpreter: `python`, `python3`,
/// `python3.12`, `python3.13t` or `pypy3.10`. An environment is made from one
/// wherever it is installed, including a home other than the one Guard
/// screens, such as the operator's own when an agent runs under a separate
/// account. A predicate or listing of it returns metadata only, and the
/// sensitive-path screens above still hold a link into a credential store.
fn interpreter_program(canonical: &Path) -> bool {
    let Some(name) = canonical.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let Some(version) = name
        .strip_prefix("python")
        .or_else(|| name.strip_prefix("pypy"))
    else {
        return false;
    };
    let version = version.strip_suffix('t').unwrap_or(version);
    version.is_empty()
        || (version.len() <= 8
            && version.starts_with(|first: char| first.is_ascii_digit())
            && version
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())))
}

fn real_directory(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir())
}

/// Whether `value` names `<venv>/bin/<child>` of a virtual environment, with
/// the child absent or a program a listing may describe.
pub(in crate::pretool) fn venv_interpreter_operand(
    value: &str,
    context: crate::pretool::PathContext<'_>,
) -> bool {
    let Some(path) = operand_path(value, context) else {
        return false;
    };
    let names: Vec<&str> = path
        .components()
        .filter_map(|component| match component {
            Component::Normal(name) => name.to_str(),
            _ => None,
        })
        .collect();
    let [.., _venv, bin, child] = names.as_slice() else {
        return false;
    };
    if *bin != "bin"
        || child.starts_with('.')
        || guard_secure_fs::sensitive_external_filename(Path::new(child))
        || guard_secure_fs::credential_named_path(Path::new(child))
    {
        return false;
    }
    let Some(bin_dir) = path.parent() else {
        return false;
    };
    let Some(venv) = bin_dir.parent() else {
        return false;
    };
    let Some(root) = venv.parent().and_then(Path::to_str) else {
        return false;
    };
    if !real_directory(venv)
        || guard_secure_fs::sensitive_path_family(venv).is_some()
        || guard_secure_fs::credential_named_path(venv)
        || !real_directory(bin_dir)
        || !std::fs::symlink_metadata(venv.join("pyvenv.cfg"))
            .is_ok_and(|metadata| metadata.is_file())
        || root.is_empty()
        || !real_directory(Path::new(root))
        || !crate::pretool::read_paths::bounded_read_target(
            root,
            context.home_dir,
            context.cwd,
            true,
        )
    {
        return false;
    }
    let metadata = match std::fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) => return error.kind() == std::io::ErrorKind::NotFound,
    };
    if !metadata.file_type().is_symlink() {
        return metadata.is_file();
    }
    let Ok(canonical) = std::fs::canonicalize(&path) else {
        return false;
    };
    if !link_hops_screened(&path)
        || !canonical.is_file()
        || guard_secure_fs::sensitive_path_family(&canonical).is_some()
        || guard_secure_fs::credential_named_path(&canonical)
        || guard_secure_fs::credential_directory_path(&canonical)
    {
        return false;
    }
    std::fs::canonicalize(venv).is_ok_and(|venv| canonical.starts_with(venv))
        || interpreter_program(&canonical)
        || context
            .home_dir
            .is_some_and(|home| super::installed_tool_program(&canonical, home))
        || crate::pretool::read_paths::resolved_path_allowed_for_operation(
            &canonical,
            context.home_dir,
            context.cwd,
            false,
            true,
        )
}

/// Whether every link the chain from `path` passes through sits outside a
/// guarded location.
///
/// `ls -l` and `readlink` print the immediate destination, not the final
/// one, so a link to `~/.ssh/shim` that itself leads to a system interpreter
/// would print the credential store's path even though the canonical target
/// passes. Each hop is placed in its canonical directory and screened by
/// name; a chain longer than the kernel would follow keeps the review.
fn link_hops_screened(path: &Path) -> bool {
    let mut current = path.to_path_buf();
    for _ in 0..MAX_LINK_HOPS {
        let Ok(metadata) = std::fs::symlink_metadata(&current) else {
            return false;
        };
        if !metadata.file_type().is_symlink() {
            return true;
        }
        let Ok(destination) = std::fs::read_link(&current) else {
            return false;
        };
        let Some(base) = current.parent() else {
            return false;
        };
        let joined = base.join(&destination);
        let (Some(name), Some(parent)) = (joined.file_name(), joined.parent()) else {
            return false;
        };
        let Ok(parent) = std::fs::canonicalize(parent) else {
            return false;
        };
        let hop = parent.join(name);
        if guard_secure_fs::sensitive_path_family(&hop).is_some()
            || guard_secure_fs::credential_named_path(&hop)
            || guard_secure_fs::credential_directory_path(&hop)
            || guard_secure_fs::sensitive_path_family(&destination).is_some()
            || guard_secure_fs::credential_named_path(&destination)
            || guard_secure_fs::credential_directory_path(&destination)
        {
            return false;
        }
        current = hop;
    }
    false
}

/// The hop budget for a link chain, under the kernel's own limit.
const MAX_LINK_HOPS: usize = 16;

#[cfg(all(test, unix))]
mod tests {
    use super::link_hops_screened;
    use std::os::unix::fs::symlink;

    /// `readlink` prints the spelling a link stores. A credential-directory
    /// alias in that spelling keeps the review even when the alias leads to
    /// a plain folder and the file name is source code, which the
    /// credential-name screen stands aside for.
    #[test]
    fn a_credential_directory_alias_in_a_link_destination_keeps_the_review() {
        let root = tempfile::tempdir().expect("temporary directory");
        let root = std::fs::canonicalize(root.path()).expect("canonical root");
        let public = root.join("public");
        std::fs::create_dir(&public).expect("public");
        std::fs::write(public.join("run.py"), "print()").expect("script");
        symlink(&public, root.join("secrets")).expect("alias");
        symlink(root.join("secrets/run.py"), root.join("aliased")).expect("aliased link");
        symlink(public.join("run.py"), root.join("plain")).expect("plain link");
        assert!(!link_hops_screened(&root.join("aliased")));
        assert!(link_hops_screened(&root.join("plain")));
    }
}
