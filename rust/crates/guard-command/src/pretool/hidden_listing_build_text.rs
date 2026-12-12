//! Build and setup files a repository commits inside a hidden folder of its
//! own, such as `.devcontainer/Dockerfile`, `.fuzz/build.sh` or
//! `.fuzz/requirements.txt`.
//!
//! The hidden-folder rules admit a document by its extension, and none of
//! these carries one they list. The file earns the read instead the way a
//! committed document does: the repository's index lists it, it is small, it
//! sits outside `.git` and every credential store, and the secret scan finds
//! nothing in it. A file named for a credential keeps its review whatever it
//! holds.

use std::path::Path;

/// Extensions of the scripts and lists a build folder keeps.
const BUILD_TEXT_EXTENSIONS: [&str; 2] = ["sh", "txt"];
/// Build files named without an extension.
///
/// A Makefile is left out: its `:=` and `?=` assignments are forms the
/// secret scan does not read as assignments, so a token set there would pass.
const BUILD_TEXT_NAMES: [&str; 2] = ["containerfile", "dockerfile"];

/// Whether `path` is such a committed, secret-free build file.
pub(in crate::pretool) fn committed_build_text(path: &Path) -> bool {
    build_text_name(path)
        && guard_secure_fs::sensitive_path_family(path).is_none()
        && !guard_secure_fs::credential_named_path(path)
        && crate::pretool::search_scope_tracked::names::committed_clean(path)
}

fn build_text_name(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let name = name.to_ascii_lowercase();
    BUILD_TEXT_NAMES.contains(&name.as_str())
        || Path::new(&name)
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| BUILD_TEXT_EXTENSIONS.contains(&extension))
}
