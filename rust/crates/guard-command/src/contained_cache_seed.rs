//! A session's box-owned tool caches, seeded from the host's by copy-on-write.
//!
//! A contained run has no network, so a package manager that starts from an
//! empty cache cannot install a package the host already fetched. With
//! contained entry on, a session's runs keep their tool caches in the
//! session's shared temporary directory, and the session's first run that
//! fetches with a package manager gets a copy-on-write clone of that
//! manager's host content cache there. A run that fetches nothing clones
//! nothing, because the clone takes seconds on a large cache, unless a spare
//! clone is ready: see [`crate::contained_cache_spare`]. The clone shares
//! blocks with the host cache until one side writes, so seeding costs no
//! space, and a write in the box never reaches a cache a host tool reads or
//! executes from.
//!
//! Seeding needs APFS clones, so it runs on macOS only; elsewhere the
//! session's caches start empty. A host cache is seeded only when it is a
//! real directory this user owns on the same volume as the session, holds at
//! most [`MAX_ENTRIES`] entries and is not secret-classed. Gradle's home is
//! never seeded, because it keeps `gradle.properties` credentials beside its
//! caches.
//!
//! The clone is made in this user's closed directory of sessions, which no
//! contained run can write, and moved into place relative to directory
//! descriptors opened without following links. A run that swaps a link in
//! for the session's cache directory therefore cannot steer the clone
//! anywhere else.

use std::path::{Path, PathBuf};

/// The cache variables a session's runs use, each below its shared temporary
/// directory `session_tmp`.
pub fn session_caches(session_tmp: &Path) -> Vec<(&'static str, PathBuf)> {
    crate::restricted_pytest::box_caches(session_tmp).into()
}

/// The directory below `session_tmp` that holds the session's caches.
pub const CACHE_DIRECTORY: &str = "cache";

/// A host cache with more entries than this is not seeded: cloning it would
/// hold the run's start for too long.
pub const MAX_ENTRIES: usize = 100_000;

/// Each seeded cache, as `(path below the session's cache directory, host
/// cache below HOME)`. The first half matches [`session_caches`].
pub const SEEDS: &[(&str, &str)] = &[
    ("npm/_cacache", ".npm/_cacache"),
    ("yarn", "Library/Caches/Yarn"),
    ("pnpm-store", "Library/pnpm/store"),
    ("bun", ".bun/install/cache"),
    ("pip", "Library/Caches/pip"),
    ("uv", ".cache/uv"),
    ("deno", "Library/Caches/deno"),
];

/// The seeds a run of `argv` may fetch from: those of each package manager a
/// command in it calls with a word that fetches. A script that fetches without
/// the command saying so starts from an empty cache. An `npx` of a tool the
/// project at `workspace` already installed fetches nothing.
pub fn wanted(argv: &[String], workspace: &Path) -> Vec<(&'static str, &'static str)> {
    let text = shell_text(argv);
    let managers: Vec<&str> = text
        .split([';', '&', '|', '(', ')', '\n', '`'])
        .filter(|command| !runs_installed_tool(command, workspace))
        .flat_map(fetching_managers)
        .collect();
    SEEDS
        .iter()
        .filter(|(relative, _)| managers.iter().any(|name| relative.starts_with(name)))
        .copied()
        .collect()
}

/// Whether `command` is `npx <tool>` for a tool in the project's
/// `node_modules/.bin`, with no flag that could name another package.
fn runs_installed_tool(command: &str, workspace: &Path) -> bool {
    let mut words = command
        .split([' ', '\t', '\'', '"'])
        .filter(|word| !word.is_empty());
    if words.next() != Some("npx") {
        return false;
    }
    let Some(tool) = words.find(|word| !matches!(*word, "-y" | "--yes" | "--no-install")) else {
        return false;
    };
    !tool.starts_with(['-', '.'])
        && !tool.contains(['/', '@'])
        && workspace.join("node_modules/.bin").join(tool).exists()
}

/// Programs that fetch no package whatever they are given.
const PLAIN: &[&str] = &[
    "[", "basename", "cat", "cd", "chmod", "cmp", "column", "comm", "cp", "cut", "date", "df",
    "diff", "dirname", "du", "echo", "egrep", "exit", "export", "false", "fgrep", "file", "find",
    "git", "grep", "head", "join", "jq", "ln", "ls", "mkdir", "mv", "nl", "paste", "printf", "pwd",
    "readlink", "realpath", "rev", "rg", "rm", "rmdir", "sed", "seq", "set", "sleep", "sort",
    "stat", "tac", "tail", "tee", "test", "touch", "tr", "true", "uniq", "wc", "which",
];

/// The directories a plain program may be named from.
const SYSTEM_BINS: &[&str] = &["/bin", "/usr/bin", "/usr/local/bin", "/opt/homebrew/bin"];

/// Whether a run of `argv` could install a package: unless every program it
/// names is a [`PLAIN`] one, it could. A package manager, a script, a task
/// runner, an interpreter and a program not known here all count.
pub fn could_install(argv: &[String]) -> bool {
    simple_commands(&shell_text(argv))
        .iter()
        .any(|command| !plain(command))
}

/// The shell text a run of `argv` executes: the string a shell is given with
/// `-c`, else the words themselves.
fn shell_text(argv: &[String]) -> String {
    match argv {
        [shell, flag, text]
            if matches!(flag.as_str(), "-c" | "-lc")
                && ["sh", "bash", "zsh"]
                    .iter()
                    .any(|name| shell.rsplit('/').next() == Some(name)) =>
        {
            text.clone()
        }
        _ => argv.join(" "),
    }
}

/// `text` cut where the shell starts another command, leaving quoted text
/// whole except for the substitutions the shell still runs inside it.
fn simple_commands(text: &str) -> Vec<String> {
    let mut commands = vec![String::new()];
    let (mut quote, mut escaped, mut previous) = (None, false, ' ');
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        let substitution = quote != Some('\'')
            && !escaped
            && (character == '`' || (character == '$' && characters.peek() == Some(&'(')));
        // The `&` of `2>&1` and `&>` redirects, it does not separate.
        let separator = quote.is_none()
            && !escaped
            && (matches!(character, ';' | '|' | '(' | ')' | '\n')
                || (character == '&'
                    && !matches!(previous, '>' | '<')
                    && characters.peek() != Some(&'>')));
        if substitution || separator {
            commands.push(String::new());
        } else {
            if !escaped && matches!(character, '\'' | '"') {
                match quote {
                    None => quote = Some(character),
                    Some(open) if open == character => quote = None,
                    Some(_) => {}
                }
            }
            if let Some(command) = commands.last_mut() {
                command.push(character);
            }
        }
        escaped = !escaped && character == '\\' && quote != Some('\'');
        previous = character;
    }
    commands
}

/// Whether one simple command runs nothing but a [`PLAIN`] program.
fn plain(command: &str) -> bool {
    let mut words = command.split_whitespace().skip_while(|word| {
        matches!(
            *word,
            "if" | "then" | "elif" | "else" | "while" | "until" | "do" | "!" | "{" | "time" | "$"
        ) || word
            .split_once('=')
            .is_some_and(|(name, _)| name.chars().all(|c| c == '_' || c.is_ascii_alphanumeric()))
    });
    let Some(word) = words.next() else {
        return true;
    };
    if matches!(word, "for" | "done" | "fi" | "esac" | "}") || word.starts_with(['>', '<', '#']) {
        return true;
    }
    let word = word.trim_matches(['\'', '"']);
    let name = match word.rsplit_once('/') {
        Some((directory, name)) if SYSTEM_BINS.contains(&directory) => name,
        Some(_) => return false,
        None => word,
    };
    PLAIN.contains(&name)
        && !(name == "find" && words.any(|word| matches!(word, "-exec" | "-execdir" | "-ok")))
}

/// The managers one simple command fetches with, each named as its seed is.
fn fetching_managers(command: &str) -> Vec<&'static str> {
    let words: Vec<&str> = command
        .split([' ', '\t', '\'', '"'])
        .filter(|word| !word.is_empty())
        .collect();
    words
        .iter()
        .enumerate()
        .filter_map(|(index, word)| {
            let name = word.rsplit('/').next().unwrap_or(word);
            let next: Vec<&str> = words[index + 1..]
                .iter()
                .filter(|word| !word.starts_with('-'))
                .take(3)
                .copied()
                .collect();
            let calls = |verbs: &[&str]| next.iter().any(|word| verbs.contains(word));
            match name {
                "npx" => Some("npm"),
                "npm" => calls(&[
                    "install", "i", "ci", "add", "update", "up", "rebuild", "create", "init",
                ])
                .then_some("npm"),
                // A bare `yarn` installs.
                "yarn" => (next.is_empty()
                    || calls(&["install", "add", "up", "upgrade", "dlx", "create"]))
                .then_some("yarn"),
                "pnpm" => calls(&[
                    "install", "i", "add", "update", "up", "fetch", "rebuild", "dlx", "create",
                ])
                .then_some("pnpm"),
                "bunx" => Some("bun"),
                "bun" => calls(&["install", "i", "add", "update", "x", "create"]).then_some("bun"),
                "uvx" => Some("uv"),
                "uv" => {
                    calls(&["sync", "add", "run", "pip", "tool", "lock", "venv"]).then_some("uv")
                }
                "deno" => Some("deno"),
                _ if name == "pip" || name.starts_with("pip3") => {
                    calls(&["install", "download", "wheel"]).then_some("pip")
                }
                _ => None,
            }
        })
        .collect()
}

/// Give the session whose shared temporary directory is `session_tmp` the
/// caches it lacks, and name the ones seeded now. When `argv`
/// [could install](could_install), each takes the spare kept in `guard_home`
/// if one is ready; without a spare, only a cache `argv` names a fetch for is
/// cloned from the host's below `home`. A cache
/// the session already has is left alone. Any failure leaves that cache empty.
#[cfg(target_os = "macos")]
pub fn seed(
    session_tmp: &Path,
    home: &Path,
    guard_home: &Path,
    argv: &[String],
    workspace: &Path,
) -> Vec<&'static str> {
    let fetching = wanted(argv, workspace);
    let take = could_install(argv);
    seed_from(session_tmp, home, guard_home, SEEDS, (take, &fetching))
}

/// Seeding needs copy-on-write clones, which only macOS provides here.
#[cfg(not(target_os = "macos"))]
pub fn seed(
    _session_tmp: &Path,
    _home: &Path,
    _guard_home: &Path,
    _argv: &[String],
    _workspace: &Path,
) -> Vec<&'static str> {
    Vec::new()
}

#[cfg(target_os = "macos")]
pub(crate) fn seed_from(
    session_tmp: &Path,
    home: &Path,
    guard_home: &Path,
    seeds: &[(&'static str, &str)],
    (take_spares, fetching): (bool, &[(&str, &str)]),
) -> Vec<&'static str> {
    use std::os::unix::fs::MetadataExt;
    let Some(session) = crate::contained_session_tmp::checked(session_tmp) else {
        return Vec::new();
    };
    let (Some(parent), Some(name)) = (session.parent(), session.file_name()) else {
        return Vec::new();
    };
    let Ok(device) = std::fs::symlink_metadata(parent).map(|metadata| metadata.dev()) else {
        return Vec::new();
    };
    let Some(parent_fd) = directory(None, parent) else {
        return Vec::new();
    };
    let Some(cache_fd) = directory(Some(&parent_fd), Path::new(name))
        .and_then(|session_fd| subdirectory(&session_fd, CACHE_DIRECTORY))
    else {
        return Vec::new();
    };
    let spares = take_spares
        .then(|| crate::contained_cache_spare::open_root(guard_home))
        .flatten();
    seeds
        .iter()
        .filter(|(relative, host)| {
            // A cache the session already has is skipped before the host
            // cache is walked, so later runs never pay for that walk.
            let host = home.join(host);
            if present(&cache_fd, Path::new(relative)) {
                return false;
            }
            let spare = spares.as_ref().is_some_and(|spares| {
                parent_of(&cache_fd, Path::new(relative)).is_some_and(|(at, leaf)| {
                    let at = at.as_ref().unwrap_or(&cache_fd);
                    crate::contained_cache_spare::take(
                        spares, guard_home, relative, &host, at, leaf,
                    )
                })
            });
            spare
                || (fetching.iter().any(|(wanted, _)| wanted == relative)
                    && source(&host, device, home)
                    && place(&parent_fd, &cache_fd, Path::new(relative), &host))
        })
        .map(|(relative, _)| *relative)
        .collect()
}

/// Whether the session's cache already holds `relative`, judged without
/// following a link or creating anything. [`place`] checks again under its
/// own descriptors, so this only saves the walk.
#[cfg(target_os = "macos")]
fn present(cache_fd: &std::os::fd::OwnedFd, relative: &Path) -> bool {
    let Some(leaf) = relative.file_name() else {
        return false;
    };
    let mut at = None;
    if let Some(middle) = relative.parent() {
        for part in middle.iter() {
            let from = at.as_ref().unwrap_or(cache_fd);
            let Some(next) = directory(Some(from), Path::new(part)) else {
                return false;
            };
            at = Some(next);
        }
    }
    let at = at.as_ref().unwrap_or(cache_fd);
    nix::sys::stat::fstatat(at, leaf, nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW).is_ok()
}

/// A directory opened without following a link, relative to `at` when given.
#[cfg(target_os = "macos")]
pub(crate) fn directory(
    at: Option<&std::os::fd::OwnedFd>,
    path: &Path,
) -> Option<std::os::fd::OwnedFd> {
    use nix::fcntl::OFlag;
    use nix::sys::stat::Mode;
    let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let fd = match at {
        Some(at) => nix::fcntl::openat(at, path, flags, Mode::empty()),
        None => nix::fcntl::open(path, flags, Mode::empty()),
    }
    .ok()?;
    let owner = nix::sys::stat::fstat(&fd).ok()?.st_uid;
    (owner == nix::unistd::getuid().as_raw()).then_some(fd)
}

/// The directory `name` below `at`, created closed if missing.
#[cfg(target_os = "macos")]
fn subdirectory(at: &std::os::fd::OwnedFd, name: &str) -> Option<std::os::fd::OwnedFd> {
    use nix::sys::stat::Mode;
    match nix::sys::stat::mkdirat(at, name, Mode::S_IRWXU) {
        Ok(()) | Err(nix::errno::Errno::EEXIST) => {}
        Err(_) => return None,
    }
    directory(Some(at), Path::new(name))
}

/// Whether `host` may seed a session: a real directory this user owns on
/// the session's volume `device`, not secret-classed, and small enough.
#[cfg(target_os = "macos")]
pub(crate) fn source(host: &Path, device: u64, home: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(metadata) = std::fs::symlink_metadata(host) else {
        return false;
    };
    metadata.file_type().is_dir()
        && metadata.uid() == nix::unistd::getuid().as_raw()
        && metadata.dev() == device
        && host.to_str().is_some_and(|text| {
            !crate::secret_path_probe::is_request_secret_path(text, None, Some(home))
        })
        && !guard_secure_fs::credential_named_path(host)
        && within_entries(host, MAX_ENTRIES)
}

/// Whether the tree below `root` holds at most `limit` entries. Links are
/// counted, never followed.
#[cfg(target_os = "macos")]
fn within_entries(root: &Path, limit: usize) -> bool {
    let mut pending = vec![root.to_path_buf()];
    let mut seen = 0usize;
    while let Some(directory) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            return false;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                return false;
            };
            seen += 1;
            if seen > limit {
                return false;
            }
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                pending.push(entry.path());
            }
        }
    }
    true
}

/// Clone `host` into the closed directory `parent`, then move the clone to
/// `relative` below the session's cache. Nothing happens when the session
/// already has that cache.
#[cfg(target_os = "macos")]
fn place(
    parent_fd: &std::os::fd::OwnedFd,
    cache_fd: &std::os::fd::OwnedFd,
    relative: &Path,
    host: &Path,
) -> bool {
    let Some((at, leaf)) = parent_of(cache_fd, relative) else {
        return false;
    };
    let at = at.as_ref().unwrap_or(cache_fd);
    if nix::sys::stat::fstatat(at, leaf, nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW).is_ok() {
        return false;
    }
    let mut suffix = [0u8; 8];
    if getrandom::fill(&mut suffix).is_err() {
        return false;
    }
    let staging_name = format!(
        ".seed-{}",
        suffix
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    // A run killed in between leaves the clone under its staging name, which
    // the session prune removes.
    clone_directory(host, parent_fd, &staging_name)
        && nix::fcntl::renameat(parent_fd, staging_name.as_str(), at, leaf).is_ok()
}

/// The directory below `cache_fd` that holds `relative`, each part opened in
/// turn and made if missing, with the name `relative` takes in it. No
/// descriptor means `cache_fd` itself.
#[cfg(target_os = "macos")]
fn parent_of<'a>(
    cache_fd: &std::os::fd::OwnedFd,
    relative: &'a Path,
) -> Option<(Option<std::os::fd::OwnedFd>, &'a std::ffi::OsStr)> {
    let leaf = relative.file_name()?;
    let mut at = None;
    if let Some(middle) = relative.parent() {
        for part in middle.iter() {
            let from = at.as_ref().unwrap_or(cache_fd);
            at = Some(subdirectory(from, part.to_str()?)?);
        }
    }
    Some((at, leaf))
}

/// One `clonefile` of the whole directory `host` to `name` in `into`, many
/// times faster than a clone per file. Links are cloned as links. A filesystem
/// without clones fails here rather than copying the cache byte by byte.
#[cfg(target_os = "macos")]
pub(crate) fn clone_directory(host: &Path, into: &std::os::fd::OwnedFd, name: &str) -> bool {
    directory(None, host).is_some_and(|source| {
        rustix::fs::fclonefileat(&source, into, name, rustix::fs::CloneFlags::NOFOLLOW).is_ok()
    })
}

#[cfg(test)]
#[path = "contained_cache_seed_tests.rs"]
mod tests;
