//! The generated Cursor hook client the native bridge answers for.
//!
//! Cursor runs `guard-runtime cursor-hook-bridge <python> -I <script>
//! --cursor-hook-event <event>`, where `<script>` is the client
//! `cursor_hook_script` kind rendered. The bridge reads the six constants
//! the renderer writes, from the current client or one an older Guard
//! installed, and answers the hook itself; the client's own code never
//! runs. A script whose constants it cannot read fails the hook closed.
//! The current client carries only those constants and the answer for a
//! hook no runtime answered: `{}` for an `after*` observer, else the
//! bridge's own unavailable denial.
//!
//! `CURSOR_SCRIPT_SHA256` is the digest of the client template with its
//! placeholders in place. The `cursor_hook_script` tests check the current
//! template against this digest, so a template change fails CI until this
//! reader is reviewed and the digest updated.

use std::path::Path;

use crate::pyjson::{self, PyVal};

/// SHA-256 of the current template with its placeholders in place.
#[cfg(test)]
pub(crate) const CURSOR_SCRIPT_SHA256: &str =
    "69a8a00c7ea451f2c9674192478bbc15e593fc75da744bd97d7d922c7c815356";

const MAX_SCRIPT_BYTES: usize = 256 * 1024;
/// Each constant line the renderer writes, as `<name> = <value>`.
const CONSTANT_NAMES: [&str; 6] = [
    "GUARD_HOME",
    "GUARD_CLI",
    "GUARD_RECOVERY_COMMAND",
    "GUARD_HOOK_ARGV",
    "GUARD_INHERIT_ENV_KEYS",
    "GUARD_HOOK_TIMEOUT_SECONDS",
];

/// The constants the bridge reads from the client.
#[derive(Debug, PartialEq)]
pub(crate) struct ScriptConstants {
    /// `GUARD_HOME`: `str(guard_home.resolve())`.
    pub(crate) guard_home: String,
    /// `_guard_hook_arg_value("--home")`.
    pub(crate) home: Option<String>,
    /// `GUARD_RECOVERY_COMMAND`: the install-time daemon recovery the
    /// client runs as `[*GUARD_RECOVERY_COMMAND, failure_kind]` when its
    /// daemon does not answer.
    pub(crate) recovery_command: Vec<String>,
    /// `GUARD_HOOK_TIMEOUT_SECONDS`: `str(int)`, at least one.
    pub(crate) timeout_seconds: u64,
}

/// A JSON string or list of strings, as the renderer's `json.dumps` writes
/// it and Python reads it back as a literal.
fn rendered_value(value: &str) -> Option<PyVal> {
    let parsed = pyjson::parse_mapping_lone_surrogates(value).ok()?;
    if parsed.mapped {
        return None;
    }
    let strings = match &parsed.value {
        PyVal::Str(_) => true,
        PyVal::List(items) => items.iter().all(|item| item.as_str().is_some()),
        _ => false,
    };
    strings.then_some(parsed.value)
}

/// `str(int)` for a positive whole number.
fn parse_timeout(token: &str) -> Option<u64> {
    if token.is_empty() || token.starts_with('0') || !token.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    token.parse().ok()
}

/// `_guard_hook_arg_value(flag)`: the item after the first `flag`, when it
/// is a non-blank string, unstripped.
fn hook_arg_value(argv: &[PyVal], flag: &str) -> Option<String> {
    let index = argv.iter().position(|item| item.as_str() == Some(flag))?;
    let value = argv.get(index + 1)?.as_str()?;
    (!crate::claude_hook_bridge_render::py_strip(value).is_empty()).then(|| value.to_owned())
}

/// The script with its rendered constants put back to the template
/// placeholders, and those constants. `None` unless each constant line
/// appears exactly once and holds a value the renderer writes.
pub(crate) fn normalize(text: &str) -> Option<(String, ScriptConstants)> {
    let mut values: [Option<&str>; 6] = [None; 6];
    let mut lines = Vec::new();
    let placeholders = CONSTANT_NAMES.map(|name| format!("{name} = __{name}__"));
    for line in text.split('\n') {
        let found = CONSTANT_NAMES.iter().enumerate().find_map(|(index, name)| {
            let value = line.strip_prefix(name)?.strip_prefix(" = ")?;
            Some((index, value))
        });
        match found {
            Some((index, value)) => {
                if values[index].replace(value).is_some() {
                    return None;
                }
                lines.push(placeholders[index].as_str());
            }
            None => lines.push(line),
        }
    }
    let [guard_home, cli, recovery, argv, inherit, timeout] = values;
    let PyVal::Str(guard_home) = rendered_value(guard_home?)? else {
        return None;
    };
    for list in [cli?, inherit?] {
        rendered_value(list)?.as_list()?;
    }
    let recovery_command = rendered_value(recovery?)?
        .as_list()?
        .iter()
        .map(|item| item.as_str().map(str::to_owned))
        .collect::<Option<Vec<_>>>()?;
    let argv = rendered_value(argv?)?;
    let constants = ScriptConstants {
        guard_home,
        home: hook_arg_value(argv.as_list()?, "--home"),
        recovery_command,
        timeout_seconds: parse_timeout(timeout?)?,
    };
    Some((lines.join("\n"), constants))
}

/// Read the client the installer wrote and return the constants it was
/// rendered with.
pub(crate) fn read_client_constants(path: &Path) -> Option<ScriptConstants> {
    // Older installations may use a linked hooks directory.
    let contents = guard_secure_fs::read_stable(path, MAX_SCRIPT_BYTES, false).ok()?;
    normalize(std::str::from_utf8(&contents.bytes).ok()?).map(|(_, constants)| constants)
}

pub(crate) fn read_unlinked_client(path: &Path) -> Option<ScriptConstants> {
    let contents = guard_secure_fs::read_bounded(path, MAX_SCRIPT_BYTES).ok()?;
    normalize(std::str::from_utf8(&contents.bytes).ok()?).map(|(_, constants)| constants)
}
