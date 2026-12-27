//! Claude Code's own `mcp remove` and `mcp add-json`, for one server of the user scope.
//!
//! Claude Code keeps its running state in the file that holds these servers and rewrites it while
//! it works, so a change goes through its commands.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::hook_env_stamp::dumps;
use crate::hook_process_spawn::run_isolated_hook_process;
use crate::pyjson::{self, PyVal};
use crate::runtime_identity_launch::{which, Environment};

pub(crate) type Entry = Vec<(String, PyVal)>;

/// Claude Code starts a full runtime for each command.
const TIMEOUT_SECONDS: f64 = 30.0;
const OUTPUT_LIMIT: usize = 64 * 1024;
/// The caller's variables a command runs with.
const VARIABLES: [&str; 15] = [
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "TEMP",
    "TMP",
    "TMPDIR",
    "APPDATA",
    "LOCALAPPDATA",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "LANG",
    "LC_ALL",
    "CLAUDE_CONFIG_DIR",
];

/// Why an entry is not the wanted one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stopped {
    /// Nothing was changed: the name is not one the commands take.
    Name,
    /// Nothing was changed: the entry is no longer the one the change was made for.
    Changed,
    /// The entry is still there, or there again: the removal did not finish.
    Remove,
    /// The entry that was there is there again.
    PutBack,
    /// Neither the wanted entry nor the earlier one is there.
    Gone,
    /// Nothing was changed: this version takes an entry only on its command line, where other
    /// programs could read the entry's variables.
    Old,
}

impl Stopped {
    pub(crate) fn words(self) -> &'static str {
        match self {
            Self::Name => "Claude Code's own commands do not accept its name.",
            Self::Changed => {
                "Its entry in Claude Code's settings just changed, so Guard left it. Try again."
            }
            Self::Remove => "`claude mcp remove` did not finish.",
            Self::PutBack => {
                "`claude mcp add-json` did not finish, so the settings are as they were."
            }
            Self::Gone => "`claude mcp add-json` did not finish and the entry is gone.",
            Self::Old => {
                "This Claude Code version is too old for Guard to change this server safely. \
                 Update Claude Code, then try again."
            }
        }
    }
}

/// How to start Claude Code's commands for one home.
pub(crate) struct Commands {
    claude: String,
    home: PathBuf,
    state: PathBuf,
    env: BTreeMap<String, String>,
}

impl Commands {
    pub(crate) fn new(
        claude: String,
        home: &Path,
        state: PathBuf,
        variable: impl Fn(&str) -> Option<String>,
    ) -> Self {
        let mut env: BTreeMap<String, String> = VARIABLES
            .iter()
            .filter_map(|key| Some(((*key).to_owned(), variable(key)?)))
            .collect();
        // The commands act on the home being set up.
        for key in ["HOME", "USERPROFILE"] {
            env.insert(key.to_owned(), home.to_string_lossy().into_owned());
        }
        Self {
            claude,
            home: home.to_path_buf(),
            state,
            env,
        }
    }

    /// Swap `current` (or nothing) for `wanted`, with `current` put back when the new entry did
    /// not arrive.
    pub(crate) fn replace(
        &self,
        name: &str,
        current: Option<&Entry>,
        wanted: &Entry,
    ) -> Result<(), Stopped> {
        if !plain_name(name) {
            return Err(Stopped::Name);
        }
        let entries = current.into_iter().chain([wanted]);
        let route = if self.reads_standard_input() {
            Route::StandardInput
        } else if entries.into_iter().any(has_variables) {
            return Err(Stopped::Old);
        } else {
            Route::Argument
        };
        // As late as it can be read. Claude Code's commands take no condition, so an edit between
        // this read and the removal is still lost.
        if self.entry(name).as_ref().map(text) != current.map(text) {
            return Err(Stopped::Changed);
        }
        if let Some(current) = current {
            if !self.removed(name) {
                // A command stopped at its deadline may have removed the entry all the same.
                let there = self.entry(name).is_some() || self.back(name, current, route);
                return Err(if there {
                    Stopped::Remove
                } else {
                    Stopped::Gone
                });
            }
        }
        if self.added(name, wanted, route) {
            return Ok(());
        }
        // A half-written entry may stand in the way of the one that worked.
        self.removed(name);
        match current {
            Some(current) if !self.back(name, current, route) => Err(Stopped::Gone),
            _ => Err(Stopped::PutBack),
        }
    }

    /// Whether `add-json` reads the entry from standard input. Claude Code before it learned this takes
    /// it only as an argument, and says nothing of `stdin` in its help.
    fn reads_standard_input(&self) -> bool {
        self.output(&["mcp", "add-json", "--help"], "")
            .is_some_and(|help| help.contains("stdin"))
    }

    fn removed(&self, name: &str) -> bool {
        self.run(&["mcp", "remove", "-s", "user", name], "")
    }

    /// Whether the earlier entry is there again.
    fn back(&self, name: &str, entry: &Entry, route: Route) -> bool {
        self.added(name, entry, route) || self.holds(name, entry)
    }

    fn entry(&self, name: &str) -> Option<Entry> {
        servers(&self.state)
            .into_iter()
            .find_map(|(found, entry)| (found == name).then_some(entry))
    }

    fn holds(&self, name: &str, entry: &Entry) -> bool {
        self.entry(name)
            .is_some_and(|found| same_launch(&found, entry))
    }

    /// The command's word is not enough: the entry has to be there.
    fn added(&self, name: &str, entry: &Entry, route: Route) -> bool {
        let entry_text = text(entry);
        let (argument, input) = match route {
            Route::StandardInput => ("-", entry_text.as_str()),
            Route::Argument => (entry_text.as_str(), ""),
        };
        self.run(&["mcp", "add-json", "-s", "user", name, argument], input)
            && self.holds(name, entry)
    }

    fn run(&self, args: &[&str], input: &str) -> bool {
        self.output(args, input).is_some()
    }

    /// What a command that finished well printed.
    fn output(&self, args: &[&str], input: &str) -> Option<String> {
        let mut argv = vec![self.claude.clone()];
        argv.extend(args.iter().map(|arg| (*arg).to_owned()));
        let result = run_isolated_hook_process(
            &argv,
            input,
            &self.home,
            &self.env,
            Some(TIMEOUT_SECONDS),
            Some(OUTPUT_LIMIT),
            None,
            None,
        );
        (result.returncode == Some(0) && !result.timed_out).then_some(result.stdout)
    }
}

/// How an entry reaches `add-json`.
#[derive(Clone, Copy)]
enum Route {
    StandardInput,
    Argument,
}

/// Whether an entry sets variables of the person's own, which often hold a key.
fn has_variables(entry: &Entry) -> bool {
    plain(entry).is_none_or(|entry| match entry.get("env") {
        None | Some(Value::Null) => false,
        Some(Value::Object(env)) => env.keys().any(|name| !guards_variable(name)),
        Some(_) => true,
    })
}

/// Whether Guard's own launch sets this variable.
pub(crate) fn guards_variable(name: &str) -> bool {
    name == "PYTHONPATH" || name.starts_with("HOL_GUARD_")
}

fn same_launch(one: &Entry, other: &Entry) -> bool {
    let (Some(one), Some(other)) = (plain(one), plain(other)) else {
        return false;
    };
    ["command", "args", "env"]
        .iter()
        .all(|key| one.get(*key) == other.get(*key))
}

/// The `claude` command: first on `PATH`, then where Claude Code's own installers put it, since
/// a program started from the desktop often has a short `PATH`.
pub(crate) fn find(home: &Path, variable: impl Fn(&str) -> Option<String>) -> Option<String> {
    let env = ["PATHEXT"]
        .iter()
        .filter_map(|key| Some(((*key).to_owned(), variable(key)?)))
        .collect::<BTreeMap<String, String>>();
    let installed = [
        home.join(".local").join("bin"),
        home.join(".claude").join("local"),
    ];
    variable("PATH")
        .into_iter()
        .chain(
            installed
                .iter()
                .map(|folder| folder.to_string_lossy().into_owned()),
        )
        .find_map(|folders| which("claude", Some(&folders), &Environment(&env)))
}

/// The user scope's servers, in the file's order.
pub(crate) fn servers(state: &Path) -> Vec<(String, Entry)> {
    std::fs::read_to_string(state).map_or_else(|_| Vec::new(), |text| servers_in(&text))
}

/// [`servers`] of settings already read.
pub(crate) fn servers_in(settings: &str) -> Vec<(String, Entry)> {
    let parsed = pyjson::parse(settings).ok();
    let Some(PyVal::Dict(servers)) = parsed.as_ref().and_then(|state| state.get("mcpServers"))
    else {
        return Vec::new();
    };
    servers
        .iter()
        .filter_map(|(name, entry)| Some((name.clone(), entry.as_dict()?.to_vec())))
        .collect()
}

/// The names Claude Code's `mcp add-json` takes, none of them readable as an option.
pub(crate) fn plain_name(name: &str) -> bool {
    !name.starts_with('-')
        && !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

pub(crate) fn plain(entry: &Entry) -> Option<Map<String, Value>> {
    serde_json::from_str(&text(entry)).ok()
}

pub(crate) fn text(entry: &Entry) -> String {
    let mut out = String::new();
    dumps(&PyVal::Dict(entry.clone()), false, false, &mut out);
    out
}

/// `claude mcp remove|add-json` as Claude Code 2.1 answers them: an entry moves to the end, an
/// existing name is refused, and the JSON comes in on standard input. A file `refuse-relay` in
/// the home makes it refuse Guard's own entry, a file `fail-remove` makes a removal that worked
/// answer with an error, and a file `old-claude` makes it a version that
/// takes the JSON only as an argument.
#[cfg(all(test, unix))]
pub(crate) fn stand_in(home: &Path) {
    use std::os::unix::fs::PermissionsExt;
    const CLAUDE: &str = r#"#!/usr/bin/env python3
import json, os, sys
home = os.environ["HOME"]
path = os.path.join(home, ".claude.json")
with open(os.path.join(home, "calls"), "a") as log:
    log.write(" ".join(sys.argv[1:]) + "\n")
old = os.path.exists(os.path.join(home, "old-claude"))
if sys.argv[1:] == ["mcp", "add-json", "--help"]:
    print("Add an MCP server with a JSON string" + ("" if old else ", or - to\nread it from stdin"))
    sys.exit(0)
state = json.load(open(path)) if os.path.exists(path) else {}
servers = state.setdefault("mcpServers", {})
verb, scope, name = sys.argv[2], sys.argv[4], sys.argv[5]
assert sys.argv[1] == "mcp" and scope == "user"
if verb == "remove":
    if servers.pop(name, None) is None:
        sys.exit(1)
    failed = os.path.exists(os.path.join(home, "fail-remove"))
else:
    if (sys.argv[6] == "-") == old:
        sys.exit(1)
    entry = json.loads(sys.argv[6] if old else sys.stdin.read())
    refused = os.path.exists(os.path.join(home, "refuse-relay")) and "mcp-relay" in entry["args"]
    if name in servers or refused:
        sys.exit(1)
    servers[name] = entry
json.dump(state, open(path, "w"), indent=2)
sys.exit(1 if verb == "remove" and failed else 0)
"#;
    let folder = home.join(".local").join("bin");
    std::fs::create_dir_all(&folder).expect("folder");
    let claude = folder.join("claude");
    std::fs::write(&claude, CLAUDE).expect("claude");
    std::fs::set_permissions(&claude, std::fs::Permissions::from_mode(0o755)).expect("mode");
}

/// A `PATH` on which the stand-in comes before a `claude` the person really has.
#[cfg(all(test, unix))]
pub(crate) fn stand_in_path(home: &Path) -> String {
    let path = std::env::var("PATH").unwrap_or_default();
    format!("{}:{path}", home.join(".local").join("bin").display())
}
