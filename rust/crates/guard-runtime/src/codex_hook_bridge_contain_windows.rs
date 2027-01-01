//! The Windows halves of the contained rewrite: the sink command line both of
//! Codex's shells read (`windows_powershell_quote.py`), the bootstrap's
//! forward-slash package root (`_sink_command_prefix`), and the request
//! snapshot in the profile's own temporary directory.

use std::io::Write;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::pyjson::PyVal;

const BOOTSTRAP_HEAD: &str = "import sys;sys.path.insert(0, ";
const BOOTSTRAP_TAIL: &str =
    ");from codex_plugin_scanner.cli import main;raise SystemExit(main(sys.argv[1:]))";
/// The bootstrap that takes its package root from the argument after it, so
/// the code itself holds no quote for a shell to read differently.
const ARGV_BOOTSTRAP: &str = "import sys;sys.path.insert(0,sys.argv.pop(1));from codex_plugin_scanner.cli import main;raise SystemExit(main(sys.argv[1:]))";
/// PowerShell ends a single-quoted literal at any of these.
const SINGLE_QUOTES: [char; 5] = ['\'', '\u{2018}', '\u{2019}', '\u{201a}', '\u{201b}'];
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const REQUEST_DIRECTORY_PREFIX: &str = "hol-guard-contained-test-";
const REQUEST_FILE_NAME: &str = "request.json";
const NAME_ATTEMPTS: usize = 16;
const NAME_CHARACTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789_";
const STALE_AFTER: Duration = Duration::from_secs(86_400);
const MAX_SCANNED_ENTRIES: usize = 4096;

/// `sink_command_line(argv)`: the sink command line Codex runs. Codex starts
/// each call in the shell the model picked for it, PowerShell or Git Bash,
/// so the line is first written in the subset both read the same way; only
/// an argv that subset cannot carry falls back to the PowerShell form.
pub(super) fn sink_command_line(argv: &[String]) -> Option<String> {
    either_shell_join(argv).or_else(|| powershell_join(argv))
}

/// Whether `sink` may replace `daemon` as the line Codex runs. A runtime path
/// only PowerShell can start must not take the place of a line Git Bash reads
/// too: the hook cannot tell which of the two shells Codex will use.
pub(super) fn reads_no_worse(sink: &[String], daemon: &[String]) -> bool {
    either_shell_join(sink).is_some() || either_shell_join(daemon).is_none()
}

/// `either_shell_join(argv)`: the program as a bare forward-slash path and
/// each argument a single-quoted literal with no quote inside it. Neither
/// shell expands anything in such a literal, and a bare path needs no call
/// operator in PowerShell, which Git Bash would read as a background `&`.
fn either_shell_join(argv: &[String]) -> Option<String> {
    let argv = argv_bootstrap(argv)?;
    let (program, arguments) = argv.split_first()?;
    let mut line = bare_program(program)?;
    for argument in arguments {
        if !quotable(argument) || argument.contains(SINGLE_QUOTES) {
            return None;
        }
        line.push_str(" '");
        line.push_str(argument);
        line.push('\'');
    }
    Some(line)
}

/// The argv with a forward-slash bootstrap moved to `ARGV_BOOTSTRAP` and its
/// package root passed as the next argument. A frozen Guard has no bootstrap
/// and is returned as it is; a bootstrap of any other shape is refused.
fn argv_bootstrap(argv: &[String]) -> Option<Vec<String>> {
    let [program, isolated, code, bootstrap, rest @ ..] = argv else {
        return Some(argv.to_vec());
    };
    if isolated != "-I" || code != "-c" {
        return Some(argv.to_vec());
    }
    let root = bootstrap
        .strip_prefix(BOOTSTRAP_HEAD)?
        .strip_suffix(BOOTSTRAP_TAIL)?
        .strip_prefix('\'')?
        .strip_suffix('\'')?;
    if root.contains(['\\', '\'']) {
        return None;
    }
    let mut moved = vec![
        program.clone(),
        isolated.clone(),
        code.clone(),
        ARGV_BOOTSTRAP.to_owned(),
        root.to_owned(),
    ];
    moved.extend_from_slice(rest);
    Some(moved)
}

/// A drive-absolute program path written with forward slashes, when every
/// character is one both shells leave alone in a bare word.
fn bare_program(program: &str) -> Option<String> {
    let path = program.replace('\\', "/");
    let bytes = path.as_bytes();
    let (drive, rest) = (bytes.get(..3)?, bytes.get(3..)?);
    let plain = drive[0].is_ascii_alphabetic()
        && &drive[1..] == b":/"
        && !rest.is_empty()
        && rest
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-/".contains(byte));
    plain.then_some(path)
}

/// `powershell_join(argv)`: each argument one single-quoted literal behind
/// the call operator, or `None` for an argument Windows PowerShell 5.1
/// cannot carry through to the native command line unchanged.
fn powershell_join(argv: &[String]) -> Option<String> {
    if argv.is_empty() || !argv.iter().all(|argument| quotable(argument)) {
        return None;
    }
    let quoted: Vec<String> = argv
        .iter()
        .map(|argument| {
            let mut literal = String::with_capacity(argument.len() + 2);
            literal.push('\'');
            for character in argument.chars() {
                if SINGLE_QUOTES.contains(&character) {
                    literal.push(character);
                }
                literal.push(character);
            }
            literal.push('\'');
            literal
        })
        .collect();
    Some(format!("& {}", quoted.join(" ")))
}

/// PowerShell 5.1 drops an empty argument, cannot pass a double quote, and
/// leaves a trailing backslash in front of the closing quote it adds around
/// an argument with whitespace.
fn quotable(argument: &str) -> bool {
    if argument.is_empty() || argument.contains('"') {
        return false;
    }
    if argument
        .chars()
        .any(|character| u32::from(character) < 0x20 || u32::from(character) == 0x7f)
    {
        return false;
    }
    !(argument.ends_with('\\') && argument.chars().any(char::is_whitespace))
}

/// `_sink_command_prefix` on Windows: the isolated bootstrap with its
/// package root written with forward slashes, which needs no escaping. A
/// bootstrap that does not hold the plain single-quoted root `repr` writes
/// is left as it is, as `str.replace` leaves it when nothing matches; a
/// frozen Guard has no bootstrap.
pub(super) fn sink_prefix(prefix: &[String]) -> Vec<String> {
    let mut command = prefix.to_vec();
    if let [_, _, _, bootstrap] = command.as_mut_slice() {
        if let Some(rewritten) = forward_slash_bootstrap(bootstrap) {
            *bootstrap = rewritten;
        }
    }
    command
}

fn forward_slash_bootstrap(bootstrap: &str) -> Option<String> {
    let literal = bootstrap
        .strip_prefix(BOOTSTRAP_HEAD)?
        .strip_suffix(BOOTSTRAP_TAIL)?;
    let inner = literal.strip_prefix('\'')?.strip_suffix('\'')?;
    let mut root = String::with_capacity(inner.len());
    let mut characters = inner.chars();
    while let Some(character) = characters.next() {
        match character {
            '\\' if characters.next() == Some('\\') => root.push('/'),
            '\\' | '\'' => return None,
            other => root.push(other),
        }
    }
    Some(format!("{BOOTSTRAP_HEAD}'{root}'{BOOTSTRAP_TAIL}"))
}

/// `Path(value).expanduser().resolve(strict=True)`, when it is a directory
/// named in UTF-8. Only the current user's `~` is expanded; another user's
/// home is declined rather than guessed.
pub(super) fn resolved_workspace(value: &str) -> Option<String> {
    let expanded = match value.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with(['/', '\\']) => {
            let home = crate::claude_hook_bridge::home_directory()?;
            format!("{}{rest}", home.to_str()?)
        }
        Some(_) => return None,
        None if value.is_empty() => ".".to_owned(),
        None => value.to_owned(),
    };
    let resolved = std::fs::canonicalize(expanded).ok()?;
    resolved.is_dir().then_some(())?;
    Some(plain_path(resolved.to_str()?))
}

/// The path without the verbatim prefix `canonicalize` adds, as
/// `Path.resolve` returns it.
fn plain_path(text: &str) -> String {
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{rest}");
    }
    text.strip_prefix(r"\\?\").unwrap_or(text).to_owned()
}

/// `trusted_windows_local_temp()`: `AppData\Local\Temp` under the profile
/// Windows records for this user, never `TEMP`, which the shell that runs
/// the sink may set differently from this hook. The sink looks for the
/// snapshot directly inside it.
fn trusted_local_temp() -> Option<PathBuf> {
    let temp = guard_runtime_windows_process::user_profile_directory()?
        .join("AppData")
        .join("Local")
        .join("Temp");
    let metadata = std::fs::symlink_metadata(&temp).ok()?;
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return None;
    }
    let resolved = std::fs::canonicalize(&temp).ok()?;
    Some(PathBuf::from(plain_path(resolved.to_str()?)))
}

/// `snapshot` with Guard's `other` sink in it, for the runtime's sink to hand
/// over a list it cannot box, or `None` when it could not read that back.
pub(super) fn naming_other_sink(
    snapshot: &PyVal,
    other: &[String],
    mapped: bool,
) -> Option<String> {
    let PyVal::Dict(mut entries) = snapshot.clone() else {
        return None;
    };
    crate::contained_test_request::other_sink(&serde_json::json!(other))?;
    let argv = other.iter().cloned().map(PyVal::Str).collect();
    entries.push((
        crate::contained_test_request::OTHER_SINK.to_owned(),
        PyVal::List(argv),
    ));
    let mut serialized = String::new();
    super::dumps(&PyVal::Dict(entries), true, mapped, &mut serialized);
    (serialized.len() <= super::MAX_REQUEST_BYTES
        && serde_json::from_str::<serde_json::Value>(&serialized).is_ok())
    .then_some(serialized)
}

/// Write `serialized` as a fresh request snapshot in a new directory named
/// as `mkdtemp` names one: the request path, or `None` with nothing left
/// behind.
pub(super) fn write_snapshot(serialized: &[u8]) -> Option<PathBuf> {
    let temp = trusted_local_temp()?;
    cleanup_stale_requests(&temp);
    for _ in 0..NAME_ATTEMPTS {
        let mut random = [0_u8; 8];
        getrandom::fill(&mut random).ok()?;
        let suffix: String = random
            .iter()
            .map(|byte| char::from(NAME_CHARACTERS[usize::from(*byte) % NAME_CHARACTERS.len()]))
            .collect();
        let directory = temp.join(format!("{REQUEST_DIRECTORY_PREFIX}{suffix}"));
        match std::fs::create_dir(&directory) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return None,
        }
        let request = directory.join(REQUEST_FILE_NAME);
        if write_request(&request, serialized).is_some() {
            return Some(request);
        }
        let _ = std::fs::remove_file(&request);
        let _ = std::fs::remove_dir(&directory);
        return None;
    }
    None
}

/// The snapshot at `path`, read back only from directly inside this user's
/// temporary directory: Windows has no owner-mode bits, so the location the
/// writer chose is what binds it. The directory comes from the profile, not
/// `TEMP`, which the hook that wrote the snapshot and the shell that runs the
/// sink may set differently. Neither level may be a reparse point, and the
/// request has to be a plain file with one link.
pub(crate) fn read_snapshot(path: &Path) -> Option<Vec<u8>> {
    with_snapshot(path, false, Some)
}

pub(crate) fn with_snapshot<T>(
    path: &Path,
    consume: bool,
    decode: impl FnOnce(Vec<u8>) -> Option<T>,
) -> Option<T> {
    use std::io::Read;
    use std::os::windows::fs::OpenOptionsExt;
    const DELETE: u32 = 0x0001_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    const GENERIC_READ: u32 = 0x8000_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let directory = path.parent()?;
    let comparable =
        |path: &Path| Some(plain_path(path.to_str()?).replace('/', "\\").to_lowercase());
    if comparable(directory.parent()?)? != comparable(&trusted_local_temp()?)? {
        return None;
    }
    let parent = std::fs::symlink_metadata(directory).ok()?;
    if !plain(&parent) || !parent.is_dir() {
        return None;
    }
    // Pin the directory without delete sharing. Both removals must target
    // the verified handles, even if the command runs for several minutes.
    let pinned = if consume {
        let handle = std::fs::OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES | DELETE)
            .share_mode(0x3)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(directory)
            .ok()?;
        let meta = handle.metadata().ok()?;
        if !plain(&meta) || !meta.is_dir() {
            return None;
        }
        Some(handle)
    } else {
        None
    };
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    if consume {
        options.access_mode(GENERIC_READ | DELETE).share_mode(0);
    }
    let file = options
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .ok()?;
    let metadata = file.metadata().ok()?;
    if !plain(&metadata)
        || !metadata.is_file()
        || metadata.len() > super::MAX_REQUEST_BYTES as u64
        || !guard_runtime_windows_process::is_single_link_handle(&file).ok()?
    {
        return None;
    }
    let mut raw = Vec::new();
    (&file)
        .take(super::MAX_REQUEST_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .ok()?;
    let payload = decode(raw)?;
    if let Some(directory) = pinned {
        guard_runtime_windows_process::mark_handle_for_delete(&file).ok()?;
        drop(file);
        let _ = guard_runtime_windows_process::mark_handle_for_delete(&directory);
    }
    Some(payload)
}

/// Stale-snapshot cleanup on Windows: a snapshot whose call never
/// ran is reclaimed after a full day. Only a plain directory holding a plain
/// request file is removed; a reparse point at either level is left alone.
fn cleanup_stale_requests(temp: &Path) {
    let Some(cutoff) = SystemTime::now().checked_sub(STALE_AFTER) else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(temp) else {
        return;
    };
    for entry in entries.take(MAX_SCANNED_ENTRIES).flatten() {
        let named = entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with(REQUEST_DIRECTORY_PREFIX));
        if named {
            let _ = reclaim(&entry.path(), cutoff);
        }
    }
}

fn reclaim(directory: &Path, cutoff: SystemTime) -> Option<()> {
    let parent = std::fs::symlink_metadata(directory).ok()?;
    if !plain(&parent) || !parent.is_dir() || parent.modified().ok()? > cutoff {
        return None;
    }
    let request = directory.join(REQUEST_FILE_NAME);
    let file = std::fs::symlink_metadata(&request).ok()?;
    if !plain(&file) || !file.is_file() || file.modified().ok()? > cutoff {
        return None;
    }
    std::fs::remove_file(&request).ok()?;
    std::fs::remove_dir(directory).ok()
}

fn plain(metadata: &std::fs::Metadata) -> bool {
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
}

fn write_request(path: &Path, serialized: &[u8]) -> Option<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .ok()?;
    file.write_all(serialized).ok()?;
    file.sync_all().ok()
}

#[cfg(test)]
#[path = "codex_hook_bridge_contain_windows_tests.rs"]
mod tests;
