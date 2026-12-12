//! Data read by new Cursor hook commands. Legacy Python clients have a
//! different path and remain readable by the legacy bridge parser.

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

pub(crate) fn read(path: &Path) -> Option<ScriptConstants> {
    if !path.is_absolute() || path.components().any(|part| part == Component::ParentDir) {
        return None;
    }
    let named = |part: &Path, name: &str| {
        part.file_name()
            .and_then(|part| part.to_str())
            .is_some_and(|part| part.eq_ignore_ascii_case(name))
    };
    let directory = path.parent()?;
    let root = directory.parent()?;
    if !named(path, FILE_NAME)
        || !(named(directory, "hooks") && named(root, ".cursor")
            || named(directory, "cursor") && named(root, "managed"))
    {
        return None;
    }
    let contents = guard_secure_fs::read_bounded(path, MAX_BYTES).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        let current = path.symlink_metadata().ok()?;
        if current.uid() != nix::unistd::geteuid().as_raw()
            || current.mode() & 0o022 != 0
            || contents.identity.ino != Some(current.ino())
            || contents.identity.dev != Some(current.dev())
        {
            return None;
        }
    }
    parse(&contents.bytes)
}
