//! Login and token code that lives in a directory named for it.
//!
//! `src/lib/auth`, `app/api/auth` and `packages/auth` hold a project's own
//! sign-in code, not stored credentials. The credential-path screen treats a
//! bare `auth` or `token` directory as a store, which is right for a file
//! under a home directory and wrong for a repository: reading the directory,
//! its `README.md` or its `package.json` was held for review.
//!
//! The folder a repository is checked out in is named for its project the
//! same way (`auth-server`, `token-service`), so its own name is read the way
//! a feature directory below it is.
//!
//! The exemption is narrow. It applies to a read, below a repository root,
//! of a directory listing (names only) or of a document or package manifest.
//! Every other screen still runs on the real path, and everything else under
//! such a directory (data files, extensionless files, anything a sibling
//! screen already refuses) keeps its review. Source files never needed it.

use std::io::Read;
use std::path::{Component, Path, PathBuf};

/// Directory names that name a feature when they sit inside a repository.
const FEATURE_DIRECTORIES: [&str; 3] = ["auth", "authorization", "token"];

/// Documents and manifests that describe code and hold no stored value.
const DOCUMENT_EXTENSIONS: [&str; 3] = ["md", "mdx", "rst"];
const MANIFEST_NAMES: [&str; 2] = ["package.json", "tsconfig.json"];

const MAX_ANCESTORS: usize = 64;
const MAX_POINTER_BYTES: u64 = 4 * 1024;

/// True when the only reason `canonical` reads as credential-named is the
/// name of the checkout it sits in, or a feature directory below a repository
/// root when what is read is a directory or a document. The caller still
/// applies every other path screen.
pub(in crate::pretool) fn feature_only_credential_name(
    canonical: &Path,
    home_dir: Option<&str>,
) -> bool {
    let Some(repository) = repository_root(canonical) else {
        return false;
    };
    // A home directory that is a work tree (a dotfiles repository) or sits inside
    // one (a container or CI home under a checkout) is where the credential-name
    // screen matters most, so nothing below it is exempt.
    let home = home_dir.and_then(|home| std::fs::canonicalize(home).ok());
    if home.is_some_and(|home| home.starts_with(&repository) && canonical.starts_with(&home)) {
        return false;
    }
    let Ok(relative) = canonical.strip_prefix(&repository) else {
        return false;
    };
    // Only a listing or a document is exempt, below a checkout named for a
    // feature as below a feature directory: `auth/config.json` and
    // `auth/.git/config` keep their review the way `src/auth/config.json` does.
    let is_directory = canonical.is_dir();
    if !is_directory && !document_or_manifest(canonical) {
        return false;
    }
    let mut neutral = repository.clone();
    let project = project_folder_name(&repository);
    if project {
        neutral.set_file_name("project");
        if !guard_secure_fs::credential_named_path(&neutral.join(relative)) {
            return true;
        }
    }
    let parts: Vec<Component<'_>> = relative.components().collect();
    let mut renamed = project;
    for (index, part) in parts.iter().enumerate() {
        let Component::Normal(name) = part else {
            return false;
        };
        let Some(name) = name.to_str() else {
            return false;
        };
        let is_last = index + 1 == parts.len();
        let feature = FEATURE_DIRECTORIES.contains(&name.to_ascii_lowercase().as_str());
        if feature && (!is_last || is_directory) {
            renamed = true;
            neutral.push("feature");
        } else {
            neutral.push(name);
        }
    }
    renamed && !guard_secure_fs::credential_named_path(&neutral)
}

/// A Git pathspec, resolved against `directory`, that names a feature
/// directory inside a repository or a directory or document below one.
///
/// Only a plain relative path qualifies: no magic, glob, parent step or
/// symbolic link on the way, so the path Git filters by is the one proven
/// here. Every other path screen still runs on the spelling with each feature
/// directory renamed, so `src/auth/.env` and `src/auth/secrets` keep their
/// review.
pub(in crate::pretool) fn feature_pathspec(
    directory: &Path,
    pathspec: &str,
    home_dir: Option<&str>,
) -> bool {
    let relative = pathspec.strip_prefix("./").unwrap_or(pathspec);
    let relative = relative.trim_end_matches('/');
    if relative.is_empty()
        || relative.starts_with(['/', ':', '~', '-'])
        || relative.contains(['*', '?', '[', '\\', '$', '`'])
        || relative
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return false;
    }
    let (Ok(base), Ok(canonical)) = (
        std::fs::canonicalize(directory),
        std::fs::canonicalize(directory.join(relative)),
    ) else {
        return false;
    };
    if canonical != base.join(relative) {
        return false;
    }
    let neutral = relative
        .split('/')
        .map(|part| {
            if FEATURE_DIRECTORIES.contains(&part.to_ascii_lowercase().as_str()) {
                "feature"
            } else {
                part
            }
        })
        .collect::<Vec<_>>()
        .join("/");
    feature_only_credential_name(&canonical, home_dir)
        && !crate::pretool::sensitive_read_path_argument(&neutral)
}

/// Whether the folder a repository is checked out in reads as
/// credential-named only because it is named for the project it holds.
///
/// `auth-server`, `token-service` and `password-reset` name a service, and a
/// repository called `auth` or `token` is the same feature directory the loop
/// below renames one level down. The name screen reads a folder's last part
/// as a filename, so a search of the whole checkout was held for review while
/// one of its `src` folder was not. A dot folder is a tool's state rather than
/// a project (`~/.password-store` is a work tree of stored passwords), and a
/// compound on a plural marker such as `prod-secrets` or `team-credentials`
/// names a store whether or not it is a repository, so both keep the screen.
fn project_folder_name(repository: &Path) -> bool {
    let Some(name) = repository.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    if name.starts_with('.') {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    FEATURE_DIRECTORIES.contains(&lower.as_str())
        || (guard_secure_fs::sensitive_external_filename(Path::new(name))
            && !guard_secure_fs::credential_directory_path(Path::new(name)))
}

/// `canonical` with its checkout folder renamed to a neutral name, when that
/// folder is named for the service it holds. A `cd` into such a checkout is
/// screened by what is left, the way a read below it already is. Every
/// exclusion of [`feature_only_credential_name`] applies: a store-named or dot
/// folder, a home that is or sits in a work tree, and a path outside one get
/// no neutral form.
pub(in crate::pretool) fn without_checkout_name(
    canonical: &Path,
    home_dir: Option<&str>,
) -> Option<PathBuf> {
    let repository = repository_root(canonical)?;
    let home = home_dir.and_then(|home| std::fs::canonicalize(home).ok());
    if home.is_some_and(|home| home.starts_with(&repository) && canonical.starts_with(&home)) {
        return None;
    }
    if !project_folder_name(&repository) {
        return None;
    }
    let relative = canonical.strip_prefix(&repository).ok()?;
    let mut neutral = repository.clone();
    neutral.set_file_name("project");
    Some(neutral.join(relative))
}

/// True when renaming the checkout folder `canonical` sits in clears both
/// name screens, so a `cd` into it is held for nothing but that folder name.
pub(in crate::pretool) fn checkout_name_only(canonical: &Path, home_dir: Option<&str>) -> bool {
    without_checkout_name(canonical, home_dir).is_some_and(|neutral| {
        neutral
            .to_str()
            .is_some_and(|text| !super::super::sensitive_command(text))
            && !guard_secure_fs::credential_named_path(&neutral)
    })
}

/// Whether `canonical`, a directory a command changes into, passes every
/// location screen once its checkout's own name is set aside: a folder named
/// for its service (`~/Code/token-service`) is entered the way `src/auth` is.
pub(in crate::pretool) fn checkout_named_directory_allowed(
    canonical: &Path,
    home_dir: Option<&str>,
    cwd: Option<&str>,
    verified_temporary: bool,
) -> bool {
    canonical.is_dir()
        && checkout_name_only(canonical, home_dir)
        && super::path_gate(
            canonical,
            home_dir,
            cwd,
            verified_temporary,
            false,
            false,
            false,
            true,
        )
}

fn document_or_manifest(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let name = name.to_ascii_lowercase();
    MANIFEST_NAMES.contains(&name.as_str())
        || Path::new(&name)
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| DOCUMENT_EXTENSIONS.contains(&extension))
}

fn repository_root(path: &Path) -> Option<PathBuf> {
    path.ancestors()
        .take(MAX_ANCESTORS)
        .find(|directory| git_work_tree(directory))
        .map(Path::to_path_buf)
}

/// A real work tree: a `.git` directory that holds a `HEAD` file, or a `.git`
/// file that is a single-purpose `gitdir:` pointer. A stray empty marker, a
/// dangling link or an unrelated file named `.git` does not make a folder a
/// repository, so it cannot lend its name-based exemption to anything below.
fn git_work_tree(directory: &Path) -> bool {
    let marker = directory.join(".git");
    let Ok(metadata) = std::fs::symlink_metadata(&marker) else {
        return false;
    };
    if metadata.is_dir() {
        return std::fs::symlink_metadata(marker.join("HEAD")).is_ok_and(|head| head.is_file());
    }
    metadata.is_file() && metadata.len() <= MAX_POINTER_BYTES && gitdir_pointer(&marker)
}

fn gitdir_pointer(marker: &Path) -> bool {
    let mut text = String::new();
    let read = crate::pretool::regular_file::open_regular(marker)
        .and_then(|file| file.take(MAX_POINTER_BYTES).read_to_string(&mut text));
    read.is_ok()
        && text
            .lines()
            .find(|line| !line.trim().is_empty())
            .and_then(|line| line.strip_prefix("gitdir: "))
            .is_some_and(|target| !target.trim().is_empty())
}

#[cfg(all(test, unix))]
#[path = "read_feature_directories_tests.rs"]
mod tests;
