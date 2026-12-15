//! Data read by new Cursor hook commands. Legacy Python clients have a
//! different path and remain readable by the legacy bridge parser.

use std::fs;
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};

use crate::cursor_hook_bridge_script::ScriptConstants;

pub(crate) const FILE_NAME: &str = "hol-guard-cursor.v1.json";
pub(crate) const FLAG: &str = "--descriptor";
pub(crate) const FEATURE: &str = "cursor-hook-descriptor-v1";
const SCHEMA: &str = "cursor-hook-descriptor.v1";
const MAX_BYTES: usize = 256 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Descriptor {
    schema: String,
    guard_home: String,
    home: Option<String>,
    recovery_command: Vec<String>,
    timeout_seconds: u64,
}

impl Descriptor {
    fn valid(&self) -> bool {
        self.schema == SCHEMA
            && Path::new(&self.guard_home).is_absolute()
            && !self.guard_home.contains('\0')
            && self
                .home
                .as_ref()
                .is_none_or(|home| !home.trim().is_empty() && !home.contains('\0'))
            && self
                .recovery_command
                .first()
                .is_some_and(|program| !program.is_empty())
            && self
                .recovery_command
                .iter()
                .all(|argument| !argument.contains('\0'))
            && (1..=crate::cursor_hook_script::HOOK_ENTRY_TIMEOUT_SECONDS)
                .contains(&self.timeout_seconds)
    }
}

pub(crate) fn render(
    guard_home: String,
    home: Option<String>,
    recovery_command: Vec<String>,
) -> Option<String> {
    let descriptor = Descriptor {
        schema: SCHEMA.to_owned(),
        guard_home,
        home,
        recovery_command,
        timeout_seconds: crate::cursor_hook_script::hook_budget_seconds(),
    };
    if !descriptor.valid() {
        return None;
    }
    let text = serde_json::to_string(&descriptor).ok()? + "\n";
    (text.len() <= MAX_BYTES).then_some(text)
}

pub(crate) fn parse(bytes: &[u8]) -> Option<ScriptConstants> {
    if bytes.len() > MAX_BYTES {
        return None;
    }
    let descriptor: Descriptor = serde_json::from_slice(bytes).ok()?;
    descriptor.valid().then_some(ScriptConstants {
        guard_home: descriptor.guard_home,
        home: descriptor.home,
        recovery_command: descriptor.recovery_command,
        timeout_seconds: descriptor.timeout_seconds,
    })
}

pub(crate) struct TrustedDescriptor {
    pub(crate) constants: ScriptConstants,
    pub(crate) source: String,
}

pub(crate) fn read(path: &Path) -> Option<TrustedDescriptor> {
    if !path.is_absolute() || path.components().any(|part| part == Component::ParentDir) {
        return None;
    }
    let named = |part: &Path, name: &str| {
        part.file_name()
            .and_then(|part| part.to_str())
            .is_some_and(|part| part.eq_ignore_ascii_case(name))
    };
    let directory = path.parent()?;
    let layout = directory.parent()?;
    if !named(path, FILE_NAME)
        || !(named(directory, "hooks") && named(layout, ".cursor")
            || named(directory, "cursor") && named(layout, "managed"))
    {
        return None;
    }
    // The registered path keeps the Cursor layout. An in-root directory alias
    // can change the physical layout, but the descriptor itself must be a
    // regular leaf and the read must stay inside the same root.
    let root = layout.parent()?;
    let canonical_root = root.canonicalize().ok()?;
    let before = path.symlink_metadata().ok()?;
    if !trusted_leaf(&before) {
        return None;
    }
    let canonical_directory = directory.canonicalize().ok()?;
    let canonical = path.canonicalize().ok()?;
    if !canonical.starts_with(&canonical_root) || canonical.parent()? != canonical_directory {
        return None;
    }
    let contents = guard_secure_fs::read_bounded(&canonical, MAX_BYTES).ok()?;
    let after = path.symlink_metadata().ok()?;
    if !trusted_leaf(&after)
        || !same_trusted_file(&before, &contents.identity)
        || !same_trusted_file(&after, &contents.identity)
        || path.canonicalize().ok()? != canonical
        || root.canonicalize().ok()? != canonical_root
    {
        return None;
    }
    let constants = parse(&contents.bytes)?;
    let source = String::from_utf8(contents.bytes).ok()?;
    Some(TrustedDescriptor { constants, source })
}

#[cfg(unix)]
fn trusted_leaf(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;

    meta.is_file()
        && meta.uid() == nix::unistd::geteuid().as_raw()
        && meta.mode() & 0o022 == 0
        && meta.nlink() == 1
}

#[cfg(windows)]
fn trusted_leaf(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;

    const REPARSE_POINT: u32 = 0x400;
    meta.is_file() && meta.file_attributes() & REPARSE_POINT == 0
}

#[cfg(not(any(unix, windows)))]
fn trusted_leaf(meta: &fs::Metadata) -> bool {
    meta.is_file()
}

#[cfg(unix)]
fn same_trusted_file(meta: &fs::Metadata, identity: &guard_secure_fs::FileIdentity) -> bool {
    use std::os::unix::fs::MetadataExt;

    identity.mode == meta.mode()
        && identity.ino == Some(meta.ino())
        && identity.dev == Some(meta.dev())
        && identity.size == meta.len()
}

#[cfg(not(unix))]
fn same_trusted_file(meta: &fs::Metadata, identity: &guard_secure_fs::FileIdentity) -> bool {
    // The secure read validates the Windows file identity during the read.
    meta.len() == identity.size
}
