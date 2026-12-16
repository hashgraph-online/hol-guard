//! BP-T163: how a browser MCP server that reaches the hook was launched.
//!
//! The relay decides a browser call with the server's launch in hand, so a shared-profile or
//! remote-debugging launch keeps its review there. A hook payload names only the server, so the
//! hook reads the launch from the harness's own MCP configuration: Claude Code's project
//! `.mcp.json`, its user state file (user and local scope), Codex's `config.toml`, Cursor's
//! `mcp.json`, Oh My Pi's `mcp.json` and `.mcp.json` and Z Code's `mcp.servers`. Cursor names no server, only the
//! command that launches it, so every Cursor entry with that exact command line is read. Oh My
//! Pi turns the dashes of a server name into underscores, so every entry whose name reads the
//! same that way is read. The
//! routine lift needs every entry that declares the server to be a local command launch of a
//! named package whose arguments and environment the hook can read; the hook adapter then
//! requires that package to be one the matched driver profile names. A server the hook finds nowhere, a remote server,
//! an entry it cannot read and a harness whose configuration it does not read all keep the review.
//!
//! The project layers are found from the session directory, so a call whose directory is unknown
//! or not absolute keeps the review. An entry whose command, arguments or environment use `$`
//! keeps it too: Claude Code expands `${VAR}` there, and the hook cannot see the value. So does an
//! entry that selects a driver configuration file (a `--config` argument or a `CONFIG`
//! environment name), since that file can attach the driver to an existing browser.
//!
//! Known limit: a server added only on the harness's command line (Claude Code's `--mcp-config`
//! and `--strict-mcp-config`, Codex's `-c mcp_servers...` overrides) or shipped by a Z Code plugin
//! is not in any file the hook reads. The hook decides on the entries the files declare under that
//! server name, and when they declare none it keeps the review.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use guard_command::hook_adapter_browser::{server_launch, LaunchLookup, ServerLaunch};
use serde_json::{Map, Value};

/// The largest configuration file the hook reads. A bigger one keeps the review.
const MAX_CONFIG_BYTES: u64 = 16 * 1024 * 1024;

/// Environment names that point a browser server at an existing browser or profile.
/// `CONFIG` names a driver configuration file, which can set any of the others.
const ATTACH_ENV_PARTS: [&str; 7] = [
    "CDP",
    "ENDPOINT",
    "DEBUGGING",
    "USER_DATA",
    "PROFILE",
    "EXTENSION",
    "CONFIG",
];

#[cfg(test)]
thread_local! {
    static TEST_HOME: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

/// Point the launch lookup at `home` for this test thread.
#[cfg(test)]
pub(crate) fn set_test_home(home: Option<PathBuf>) {
    TEST_HOME.with(|slot| *slot.borrow_mut() = home);
}

/// The home whose user configuration the lookup reads: the one the hook reports, which is the
/// harness's own. The resident that decides the call can run with another `HOME`, for example
/// when the Desktop app or a service manager started it, so its own is only the fallback for a
/// caller that reports none.
fn home(reported: Option<&str>) -> Option<PathBuf> {
    if let Some(reported) = reported.map(Path::new).filter(|home| home.is_absolute()) {
        return Some(reported.to_path_buf());
    }
    #[cfg(test)]
    {
        TEST_HOME.with(|slot| slot.borrow().clone())
    }
    #[cfg(not(test))]
    {
        std::env::var_os("HOME")
            .filter(|home| !home.is_empty())
            .map(PathBuf::from)
    }
}

/// Every launch `harness`'s configuration declares for `server`, as seen from a session in `cwd`.
/// `None` when `cwd` is unknown or not absolute, when any declaring entry is not a readable local
/// launch of a named package, when an entry's environment points the browser at an existing one,
/// or when no entry declares the server. `home_dir` is the user home the hook reports.
pub(super) fn server_launches(
    harness: &str,
    lookup: LaunchLookup<'_>,
    cwd: Option<&str>,
    home_dir: Option<&str>,
) -> Option<Vec<ServerLaunch>> {
    let entries = declared_entries(harness, lookup, cwd, home_dir)?;
    entries.iter().map(local_launch).collect()
}

/// Whether every entry `harness`'s configuration declares for `server` is a readable local launch
/// wrapped in this runtime's own relay (BP-T065), so the relay sees each call to it and decides it
/// with the page it confirms. Each relay must decide with `guard_home`, the home whose grants and
/// blocks the hook read: a relay told another home would apply another policy. `false` whenever
/// [`server_launches`] finds no launch.
pub(super) fn server_relayed(
    harness: &str,
    lookup: LaunchLookup<'_>,
    cwd: Option<&str>,
    home_dir: Option<&str>,
    guard_home: &Path,
) -> bool {
    let Ok(guard_home) = std::fs::canonicalize(guard_home) else {
        return false;
    };
    declared_entries(harness, lookup, cwd, home_dir).is_some_and(|entries| {
        entries.iter().all(|entry| {
            let args: Option<Vec<String>> = match entry.get("args") {
                Some(Value::Array(items)) => items
                    .iter()
                    .map(|item| item.as_str().map(str::to_owned))
                    .collect(),
                _ => None,
            };
            let command = entry.get("command").and_then(Value::as_str);
            matches!(
                (command, args),
                (Some(command), Some(args)) if matches!(
                    relayed_launch(command, &args),
                    Relayed::Launch(relay)
                        if std::fs::canonicalize(&relay.guard_home).is_ok_and(|home| home == guard_home)
                )
            ) && local_launch(entry).is_some()
        })
    })
}

/// Every entry that declares the server, or `None` when the lookup cannot read them all or finds
/// none.
fn declared_entries(
    harness: &str,
    lookup: LaunchLookup<'_>,
    cwd: Option<&str>,
    home_dir: Option<&str>,
) -> Option<Vec<Map<String, Value>>> {
    let home = home(home_dir)?;
    let cwd = Path::new(cwd?);
    if !cwd.is_absolute() {
        return None;
    }
    let entries = match (harness, lookup) {
        ("claude-code", LaunchLookup::Server(server)) => {
            claude_code_entries(&home, cwd, &Select::Name(server))?
        }
        ("codex", LaunchLookup::Server(server)) => {
            codex_entries(&home, cwd, &Select::Name(server))?
        }
        ("omp", LaunchLookup::Server(server)) => {
            omp_entries(&home, cwd, &Select::Token(server.replace('-', "_")))?
        }
        ("zcode", LaunchLookup::Server(server)) => {
            zcode_entries(&home, cwd, &Select::Name(server))?
        }
        ("cursor", LaunchLookup::Server(server)) => {
            cursor_entries(&home, cwd, &Select::Name(server))?
        }
        ("cursor", LaunchLookup::Command(command)) => {
            cursor_entries(&home, cwd, &Select::Command(command))?
        }
        _ => return None,
    };
    (!entries.is_empty()).then_some(entries)
}

/// A local command launch, or `None` for a remote server, an unreadable entry, a command that
/// names no package (`server_launch`), a `$` the harness may expand, a driver configuration file,
/// an environment file or an environment that attaches the browser to an existing one.
fn local_launch(entry: &Map<String, Value>) -> Option<ServerLaunch> {
    let command = entry
        .get("command")
        .and_then(Value::as_str)
        .filter(|command| !command.trim().is_empty() && !command.contains('$'))?;
    if entry.contains_key("url") || entry.contains_key("serverUrl") {
        return None;
    }
    // Cursor's `envFile` loads more variables from a file the hook does not read, and they can
    // attach the browser to an existing one.
    if entry.contains_key("envFile") || entry.contains_key("env_file") {
        return None;
    }
    let args = match entry.get("args") {
        None => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()?,
        Some(_) => return None,
    };
    // Guard's own installer wraps a server in its relay; the relay launches the command and
    // arguments it names, so the hook reads that launch.
    let (command, args, relayed_env) = match relayed_launch(command, &args) {
        Relayed::Not => (command.to_owned(), args, Vec::new()),
        Relayed::Launch(relay) => (relay.command, relay.args, relay.server_env_keys),
        Relayed::Unreadable => return None,
    };
    if command.contains('$') || relayed_env.iter().any(|name| attach_env(name)) {
        return None;
    }
    if args.iter().any(|arg| arg.contains('$') || config_arg(arg)) {
        return None;
    }
    match entry.get("env") {
        None => {}
        Some(Value::Object(env)) => {
            let unreadable = env.iter().any(|(name, value)| {
                attach_env(name) || value.as_str().is_none_or(|text| text.contains('$'))
            });
            if unreadable {
                return None;
            }
        }
        Some(_) => return None,
    }
    // Codex passes the variables `env_vars` names through from its own environment.
    match entry.get("env_vars") {
        None => {}
        Some(Value::Array(names)) => {
            if names
                .iter()
                .any(|name| name.as_str().is_none_or(attach_env))
            {
                return None;
            }
        }
        Some(_) => return None,
    }
    server_launch(&command, &args)
}

/// Whether an entry's launch is Guard's own relay, and the launch it wraps.
pub(crate) enum Relayed {
    /// Not a relay launch: the entry's own command runs.
    Not,
    /// Guard's relay, which launches this server.
    Launch(Box<crate::mcp_relay_args::RelayArgs>),
    /// This runtime's `mcp-relay` with arguments it would refuse.
    Unreadable,
}

/// [`Relayed::Launch`] only when `command` is this runtime's own executable and its first
/// argument is the `mcp-relay` subcommand. Any other path, including another copy of the
/// runtime, is a wrapper the hook cannot see into and stays [`Relayed::Not`], so the package
/// check keeps its review.
pub(crate) fn relayed_launch(command: &str, args: &[String]) -> Relayed {
    if args.first().map(String::as_str) != Some("mcp-relay") || !own_executable(command) {
        return Relayed::Not;
    }
    match crate::mcp_relay_args::parse(&args[1..]) {
        Ok(relay) => Relayed::Launch(Box::new(relay)),
        Err(_) => Relayed::Unreadable,
    }
}

/// Whether `command` resolves to the executable this process runs from.
fn own_executable(command: &str) -> bool {
    let command = Path::new(command);
    if !command.is_absolute() {
        return false;
    }
    let own = std::env::current_exe().and_then(std::fs::canonicalize);
    matches!(
        (own, std::fs::canonicalize(command)),
        (Ok(own), Ok(named)) if own == named
    )
}

/// A `--config` argument, alone or as `--config=<path>`.
fn config_arg(arg: &str) -> bool {
    arg == "--config" || arg.starts_with("--config=")
}

fn attach_env(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    ATTACH_ENV_PARTS.iter().any(|part| upper.contains(part))
}

/// Every Claude Code entry that declares `server`: each `.mcp.json` from the session directory
/// up to the filesystem root, then the user state file's user scope and the local scope of each
/// of those directories. Claude Code keys both by the project root, and the session directory can
/// be any folder below it after a `cd`, so every ancestor is read: an override in any of them is
/// part of the union, and every entry must pass. `None` when a file that exists cannot be read as
/// a JSON object.
fn claude_code_entries(
    home: &Path,
    cwd: &Path,
    select: &Select<'_>,
) -> Option<Vec<Map<String, Value>>> {
    let ancestors: Vec<&Path> = cwd.ancestors().collect();
    let mut entries = Vec::new();
    for dir in &ancestors {
        if let Some(project) = json_object(&dir.join(".mcp.json"))? {
            push_entries(&mut entries, project.get("mcpServers"), select)?;
        }
    }
    if let Some(state) = json_object(&home.join(".claude.json"))? {
        push_entries(&mut entries, state.get("mcpServers"), select)?;
        let projects = state.get("projects").and_then(Value::as_object);
        for dir in &ancestors {
            let key = dir.to_str()?;
            let local = projects
                .and_then(|projects| projects.get(key))
                .and_then(Value::as_object)
                .and_then(|project| project.get("mcpServers"));
            push_entries(&mut entries, local, select)?;
        }
    }
    Some(entries)
}

/// Codex's `mcp_servers.<server>` tables: the user layer from `$CODEX_HOME/config.toml` or
/// `~/.codex`, and the project layer `.codex/config.toml` in the session directory and each of
/// its parents. Codex applies a project layer only for a trusted project, so reading every one is
/// the stricter union.
fn codex_entries(home: &Path, cwd: &Path, select: &Select<'_>) -> Option<Vec<Map<String, Value>>> {
    let codex_home = std::env::var_os("CODEX_HOME")
        .filter(|path| !path.is_empty() && cfg!(not(test)))
        .map_or_else(|| home.join(".codex"), PathBuf::from);
    let layers = std::iter::once(codex_home.join("config.toml"))
        .chain(cwd.ancestors().map(|dir| dir.join(".codex/config.toml")));
    let mut entries = Vec::new();
    for layer in layers {
        let Some(text) = bounded_text(&layer)? else {
            continue;
        };
        let table: toml::Table = text.parse().ok()?;
        let config = serde_json::to_value(table).ok()?;
        push_entries(&mut entries, config.get("mcp_servers"), select)?;
    }
    Some(entries)
}

/// Cursor's `mcpServers`: the user file `~/.cursor/mcp.json`, then the project file
/// `.cursor/mcp.json` in the session directory and each of its parents.
fn cursor_entries(home: &Path, cwd: &Path, select: &Select<'_>) -> Option<Vec<Map<String, Value>>> {
    let files = std::iter::once(home.join(".cursor/mcp.json"))
        .chain(cwd.ancestors().map(|dir| dir.join(".cursor/mcp.json")));
    json_entries(files, select)
}

/// Oh My Pi's `mcpServers`: `mcp.json` and `.mcp.json` in the agent directory
/// (`~/.omp/agent`, or `PI_CODING_AGENT_DIR` when set) and in the `.omp` folder of the session
/// directory and each of its parents.
fn omp_entries(home: &Path, cwd: &Path, select: &Select<'_>) -> Option<Vec<Map<String, Value>>> {
    let mut roots = vec![home.join(".omp/agent")];
    roots.extend(
        std::env::var_os("PI_CODING_AGENT_DIR")
            .filter(|path| !path.is_empty() && cfg!(not(test)))
            .map(PathBuf::from),
    );
    roots.extend(cwd.ancestors().map(|dir| dir.join(".omp")));
    let files = roots
        .iter()
        .flat_map(|root| [root.join("mcp.json"), root.join(".mcp.json")]);
    json_entries(files, select)
}

/// Z Code's `mcp.servers`: `config.json` (the Desktop app) and `setting.json` (the npm CLI) in
/// `.zcode/cli` under `$ZCODE_HOME` or the home folder, then the project file
/// `.zcode/cli/config.json` in the session directory and each of its parents. A `ZCODE_HOME` that
/// is not an absolute path keeps the review.
fn zcode_entries(home: &Path, cwd: &Path, select: &Select<'_>) -> Option<Vec<Map<String, Value>>> {
    let zcode_home = match std::env::var_os("ZCODE_HOME").filter(|path| !path.is_empty()) {
        Some(path) if cfg!(not(test)) => PathBuf::from(path),
        _ => home.to_path_buf(),
    };
    if !zcode_home.is_absolute() {
        return None;
    }
    let user = zcode_home.join(".zcode/cli");
    let files = [user.join("config.json"), user.join("setting.json")]
        .into_iter()
        .chain(
            cwd.ancestors()
                .map(|dir| dir.join(".zcode/cli/config.json")),
        );
    let mut entries = Vec::new();
    let mut read = std::collections::BTreeSet::new();
    for file in files.filter(|file| read.insert(file.clone())) {
        if let Some(config) = json_object(&file)? {
            let servers = config.get("mcp").and_then(|mcp| mcp.get("servers"));
            push_entries(&mut entries, servers, select)?;
        }
    }
    Some(entries)
}

fn json_entries(
    files: impl Iterator<Item = PathBuf>,
    select: &Select<'_>,
) -> Option<Vec<Map<String, Value>>> {
    let mut entries = Vec::new();
    let mut read = std::collections::BTreeSet::new();
    // The home folder is often an ancestor of the session, so its file can come up twice.
    for file in files.filter(|file| read.insert(file.clone())) {
        if let Some(config) = json_object(&file)? {
            push_entries(&mut entries, config.get("mcpServers"), select)?;
        }
    }
    Some(entries)
}

/// Which entries of a server table the lookup reads.
enum Select<'a> {
    /// The entry under this exact name.
    Name(&'a str),
    /// Every entry whose name, with its dashes turned into underscores, is this token.
    Token(String),
    /// Every entry whose command and arguments, joined by spaces, are this command line.
    Command(&'a str),
}

/// Add every entry of `servers` that `select` reads. `None` when a selected entry is not an
/// object, or when a command lookup meets an entry whose launch it cannot compare.
fn push_entries(
    entries: &mut Vec<Map<String, Value>>,
    servers: Option<&Value>,
    select: &Select<'_>,
) -> Option<()> {
    let Some(servers) = servers.and_then(Value::as_object) else {
        return Some(());
    };
    for (name, entry) in servers {
        let selected = match select {
            Select::Name(server) => name == server,
            Select::Token(token) => name.replace('-', "_") == *token,
            Select::Command(_) => true,
        };
        if !selected {
            continue;
        }
        let Value::Object(entry) = entry else {
            return None;
        };
        if let Select::Command(command) = select {
            if !same_launch(entry, command)? {
                continue;
            }
        }
        entries.push(entry.clone());
    }
    Some(())
}

/// Whether `entry` launches exactly `command`. An entry with no command is a remote server and
/// launches nothing; `None` when the command or arguments are not text.
fn same_launch(entry: &Map<String, Value>, command: &str) -> Option<bool> {
    let program = match entry.get("command") {
        None => return Some(false),
        Some(value) => value.as_str()?,
    };
    let mut words: Vec<&str> = program.split_whitespace().collect();
    match entry.get("args") {
        None => {}
        Some(Value::Array(items)) => {
            for item in items {
                words.extend(item.as_str()?.split_whitespace());
            }
        }
        Some(_) => return None,
    }
    Some(words.into_iter().eq(command.split_whitespace()))
}

/// The JSON object a configuration file holds: `Some(None)` when the file does not exist, `None`
/// when it exists but cannot be read as a JSON object within the size bound.
fn json_object(path: &Path) -> Option<Option<Map<String, Value>>> {
    let Some(text) = bounded_text(path)? else {
        return Some(None);
    };
    match serde_json::from_str(&text).ok()? {
        Value::Object(map) => Some(Some(map)),
        _ => None,
    }
}

fn bounded_text(path: &Path) -> Option<Option<String>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Some(None),
        Err(_) => return None,
    };
    let mut text = String::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_string(&mut text)
        .ok()?;
    if text.len() as u64 > MAX_CONFIG_BYTES {
        return None;
    }
    Some(Some(text))
}

#[cfg(test)]
#[path = "policy_enforcement_browser_launch_tests.rs"]
mod tests;
