//! The `rg` a desktop agent app ships inside its own bundle.
//!
//! The Codex desktop app puts its bundle's resources on the session's `PATH`,
//! ahead of any other `rg`. The box runs that one file, read and execute only.
//! Nothing else in the bundle is granted, and no host route trusts it.
use super::owned_and_sealed;
use super::*;
use std::os::unix::fs::MetadataExt;

const APPLICATIONS: &str = "/Applications";
/// The folder the app puts on `PATH`, below the applications folder.
const RESOURCES: &str = "ChatGPT.app/Contents/Resources";
/// Where the bundle keeps the program, below `RESOURCES`. The `rg` directly in
/// `RESOURCES` is a link to it.
const BUNDLED: &str = "codex-cli/codex-path";
const PROGRAM: &str = "rg";

#[cfg(test)]
thread_local! {
    pub(in crate::restricted_pytest) static TEST_APPLICATIONS:
        std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

fn applications() -> PathBuf {
    #[cfg(test)]
    if let Some(folder) = TEST_APPLICATIONS.with(|folder| folder.borrow().clone()) {
        return folder;
    }
    PathBuf::from(APPLICATIONS)
}

/// The two `PATH` folders of the bundle that hold `rg`.
fn folders() -> [PathBuf; 2] {
    let resources = applications().join(RESOURCES);
    let bundled = resources.join(BUNDLED);
    [resources, bundled]
}

/// What the box must be granted to run the app's `rg` from the `PATH` folder
/// `entry`: the program, and the link to it when `entry` reaches it by one.
///
/// Every folder above both, to the filesystem root, is held to the standard
/// of Homebrew's: `/Applications` is group-writable by `admin`, whose members
/// can already administer the machine.
pub(super) fn bundled_rg(entry: &Path, workspace: &Path) -> Option<Vec<PathBuf>> {
    let folders = folders();
    if !folders.iter().any(|folder| folder == entry) {
        return None;
    }
    let [_, bundled] = folders;
    let program = bundled.join(PROGRAM);
    let named = entry.join(PROGRAM);
    // A link anywhere else, inside the bundle or out of it, resolves to some
    // other file and is refused.
    if named.canonicalize().ok()? != program || path_is_within(&program, workspace) {
        return None;
    }
    let metadata = std::fs::symlink_metadata(&program).ok()?;
    let uid = nix::unistd::geteuid().as_raw();
    let sound = metadata.file_type().is_file()
        && (metadata.uid() == 0 || metadata.uid() == uid)
        && metadata.mode() & 0o022 == 0
        && metadata.mode() & 0o111 != 0;
    let sealed = |file: &Path| file.ancestors().skip(1).all(owned_and_sealed);
    if !sound || !sealed(&program) || !sealed(&named) {
        return None;
    }
    let mut grants = vec![program.clone()];
    if named != program {
        grants.push(named);
    }
    Some(grants)
}

/// The box `PATH` as it answers a lookup of `name`. The box can see nothing in
/// the bundle's folders but `rg`, so it finds any other name further along.
pub(in crate::restricted_pytest) fn box_path(name: &str, sandbox_path: &str) -> String {
    if name == PROGRAM {
        return sandbox_path.to_owned();
    }
    let folders = folders();
    sandbox_path
        .split(':')
        .filter(|entry| !folders.iter().any(|folder| folder == Path::new(entry)))
        .collect::<Vec<_>>()
        .join(":")
}
