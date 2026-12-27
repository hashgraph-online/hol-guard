//! Command-line browser drivers read as browser actions (BPN-T087, PRD D1).
//!
//! `playwright-cli click e3` and `agent-browser click @e3` do what the Playwright MCP tool
//! `browser_click` does, through a shell command. This module reads one such command as the
//! browser call it is, under the names of the Playwright MCP profile, so the card, the risk
//! screen, the live view and a site grant answer it as they answer the MCP call.
//!
//! Only a single plain command is read: no chain, pipe, redirect, expansion, line break or
//! environment prefix. A subcommand or a flag form this module does not know reads as `None`, and
//! the command keeps its ordinary shell review.

use serde_json::{json, Map, Value};

mod agent_browser;
mod playwright_cli;

/// The MCP server name a driver command is judged under, so the MCP route's rules read it. Its
/// identity names the tool and the kind of browser, so an allow for one never answers the other.
pub const CLI_SERVER: &str = "playwright";
/// The harness tools that carry a shell command in `command`.
const SHELL_TOOLS: [&str; 10] = [
    "bash",
    "shell",
    "terminal",
    "run_command",
    "run_shell_command",
    "run_terminal_cmd",
    "run_terminal_command",
    "exec_command",
    "execute_command",
    "local_shell",
];
/// Package runners whose first plain word names the program they run.
const RUNNERS: [&str; 3] = ["npx", "bunx", "pnpx"];

/// A command-line browser driver Guard reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliDriver {
    PlaywrightCli,
    AgentBrowser,
}

impl CliDriver {
    /// The driver's program name.
    pub const fn program(self) -> &'static str {
        match self {
            Self::PlaywrightCli => "playwright-cli",
            Self::AgentBrowser => "agent-browser",
        }
    }
}

/// What a command says about the browser its session drives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliLaunch {
    /// The command does not start a browser, so an earlier command decides.
    Continues,
    /// A fresh browser with an in-memory profile.
    Throwaway,
    /// A profile the tool keeps on disk for itself.
    Kept,
    /// The person's own browser or profile, or a saved sign-in.
    Own,
    /// A launch option Guard cannot read further, such as a settings file.
    Unread,
}

/// One driver command, read as a browser call.
#[derive(Debug, Clone, PartialEq)]
pub struct CliBrowserCall {
    pub driver: CliDriver,
    /// The tool's own session name; `None` is its default session.
    pub session: Option<String>,
    /// The Playwright MCP tool that does the same.
    pub tool: &'static str,
    pub arguments: Map<String, Value>,
    pub launch: CliLaunch,
}

impl CliBrowserCall {
    /// The name a harness gives the MCP tool that does the same.
    pub fn tool_name(&self) -> String {
        format!("mcp__{CLI_SERVER}__{}", self.tool)
    }
}

/// The browser call a hook payload's shell command makes, when it is one driver command.
pub fn cli_browser_call(payload: &Value) -> Option<CliBrowserCall> {
    let root = payload.as_object()?;
    let field = |names: [&str; 2]| names.iter().find_map(|name| root.get(*name));
    let tool = field(["tool_name", "toolName"])?.as_str()?.trim();
    let leaf = tool.rsplit('.').next()?.to_ascii_lowercase();
    if !SHELL_TOOLS.contains(&leaf.as_str()) {
        return None;
    }
    let input = field(["tool_input", "toolInput"])?.as_object()?;
    let command = match (input.get("command"), input.get("cmd")) {
        (Some(command), None) | (None, Some(command)) => command.as_str()?,
        _ => return None,
    };
    read_command(command)
}

/// `payload` with its driver command replaced by the MCP call it makes; every other field stays.
/// `None` when the payload carries no driver command.
pub fn as_mcp_payload(payload: &Value) -> Option<Value> {
    let call = cli_browser_call(payload)?;
    let mut root = payload.as_object()?.clone();
    for name in ["tool_name", "toolName", "tool_input", "toolInput"] {
        root.remove(name);
    }
    root.insert("tool_name".to_owned(), json!(call.tool_name()));
    root.insert("tool_input".to_owned(), Value::Object(call.arguments));
    Some(Value::Object(root))
}

/// The browser call one command line makes.
pub fn read_command(command: &str) -> Option<CliBrowserCall> {
    read_command_on(command, cfg!(windows))
}

/// The caller cannot currently prove a POSIX shell on Windows. Do not convert
/// syntax whose words or command boundaries can differ in CMD into browser calls.
fn read_command_on(command: &str, cmd_may_run: bool) -> Option<CliBrowserCall> {
    // The name check is cheap and turns away every other command before any parsing.
    if !["playwright", "agent-browser"]
        .iter()
        .any(|name| command.contains(name))
        || !crate::command_pattern_allow::is_simple_command(command)
        || shell_would_expand(command)
        || cmd_would_expand(command)
        || cmd_may_run
            && command.contains(['%', '!', '^', '&', '|', '<', '>', '(', ')', '\'', '\\'])
    {
        return None;
    }
    let words = crate::command_launcher_floors::shlex_split(command).ok()?;
    let (driver, rest) = driver_words(&words)?;
    match driver {
        CliDriver::PlaywrightCli => playwright_cli::read(rest),
        CliDriver::AgentBrowser => agent_browser::read(rest),
    }
}

/// Whether an unquoted `*`, `?`, `[` or `{` could make the shell pass other words than the ones written.
fn shell_would_expand(command: &str) -> bool {
    let (mut single, mut double) = (false, false);
    let mut characters = command.chars();
    while let Some(character) = characters.next() {
        match character {
            '\\' if !single => {
                characters.next();
            }
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '*' | '?' | '[' | '{' if !single && !double => return true,
            _ => {}
        }
    }
    false
}

/// Whether the Windows command prompt could put a variable's value in place of a `%NAME%`, quoted
/// or not. Two percent-encoded letters in a row, as in `%C3%A9`, are part of an address.
fn cmd_would_expand(command: &str) -> bool {
    let parts: Vec<&str> = command.split('%').collect();
    // Only a part with a percent sign on both sides can be a name.
    parts.len() > 2
        && parts[1..parts.len() - 1].iter().any(|part| {
            let name = part.split(':').next().unwrap_or_default();
            let encoded = part.len() == 2 && part.bytes().all(|byte| byte.is_ascii_hexdigit());
            !encoded
                && name.starts_with(|first: char| first.is_ascii_alphabetic() || first == '_')
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_()-.".contains(&byte))
        })
}

/// The driver a command line starts, by its bare name or through a package runner, and the words
/// after it. A path is not read: a file of that name could be any program.
fn driver_words(words: &[String]) -> Option<(CliDriver, &[String])> {
    let (first, mut rest) = words.split_first()?;
    let mut program = first.as_str();
    if RUNNERS.contains(&program) {
        while let Some((flag, after)) = rest.split_first() {
            if !matches!(flag.as_str(), "-y" | "--yes") {
                break;
            }
            rest = after;
        }
        let (package, after) = rest.split_first()?;
        rest = after;
        program = package_name(package)?;
        if program == "playwright" {
            let (subcommand, after) = rest.split_first()?;
            return (subcommand == "cli").then_some((CliDriver::PlaywrightCli, after));
        }
    }
    match program {
        "playwright-cli" | "@playwright/cli" => Some((CliDriver::PlaywrightCli, rest)),
        "agent-browser" => Some((CliDriver::AgentBrowser, rest)),
        _ => None,
    }
}

/// `@scope/name@1.2` without its version or tag. `None` when what follows the name points somewhere
/// else, such as `name@file:folder` or `name@npm:other`: that is another program under this name.
fn package_name(package: &str) -> Option<&str> {
    let Some(at) = package.get(1..)?.find('@').map(|at| at + 1) else {
        return Some(package);
    };
    let version = &package[at + 1..];
    let registry = !version.is_empty()
        && version.chars().all(|character| {
            character.is_ascii_alphanumeric()
                || matches!(character, '.' | '-' | '+' | '^' | '~' | '_')
        });
    registry.then_some(&package[..at])
}

/// A command's words after the program, split into plain words and options.
#[derive(Debug, Default)]
struct Words {
    plain: Vec<String>,
    /// Option name without dashes, and its value; `None` for a switch.
    options: Vec<(String, Option<String>)>,
}

impl Words {
    /// Reads `words`. `switches` never take a value; `valued` options take the next word when they
    /// have no `=`. Any other option is read only in its `--name=value` form, because Guard cannot
    /// tell whether the next word belongs to it.
    fn read(words: &[String], switches: &[&str], valued: &[&str]) -> Option<Self> {
        let mut read = Self::default();
        let mut words = words.iter();
        while let Some(word) = words.next() {
            let dashes = word.len() - word.trim_start_matches('-').len();
            // A negative number is a value, as in `mousewheel 0 -100`.
            let negative = dashes == 1 && word[1..].parse::<f64>().is_ok();
            if dashes == 0 || word.len() == dashes || negative {
                if word.len() == dashes && dashes == 2 {
                    return None;
                }
                read.plain.push(word.clone());
                continue;
            }
            let option = &word[dashes..];
            if let Some((name, value)) = option.split_once('=') {
                read.options.push((name.to_owned(), Some(value.to_owned())));
            } else if switches.contains(&option) {
                read.options.push((option.to_owned(), None));
            } else if valued.contains(&option) {
                let value = words.next()?.clone();
                read.options.push((option.to_owned(), Some(value)));
            } else {
                return None;
            }
        }
        Some(read)
    }

    /// Whether one of `names` is given. Only one of `switches` is turned off by `false`; for any
    /// other option that is a value, such as a sign-in file of that name.
    fn has(&self, names: &[&str], switches: &[&str]) -> bool {
        self.options.iter().any(|(name, value)| {
            let off = value.as_deref() == Some("false") && switches.contains(&name.as_str());
            names.contains(&name.as_str()) && !off
        })
    }

    /// Whether every option is one of `switches` or `valued`.
    fn only(&self, switches: &[&str], valued: &[&str]) -> bool {
        self.options
            .iter()
            .all(|(name, _)| switches.contains(&name.as_str()) || valued.contains(&name.as_str()))
    }

    /// Whether multiple spellings of the same option were provided.
    fn repeated(&self, names: &[&str]) -> bool {
        self.options
            .iter()
            .filter(|(name, _)| names.contains(&name.as_str()))
            .count()
            > 1
    }

    /// Takes the last value of an option out, with every other use of it.
    fn take(&mut self, names: &[&str]) -> Option<String> {
        let mut taken = None;
        self.options.retain(|(name, value)| {
            let named = names.contains(&name.as_str());
            if named {
                taken.clone_from(value);
            }
            !named
        });
        taken
    }

    /// The options as call arguments, under their camel-case names, so the risk screen reads each.
    fn arguments(&self) -> Map<String, Value> {
        self.options
            .iter()
            .map(|(name, value)| {
                let value = value.as_ref().map_or(Value::Bool(true), |text| json!(text));
                (camel_case(name), value)
            })
            .collect()
    }
}

fn camel_case(name: &str) -> String {
    let mut parts = name.split('-');
    let mut joined = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        let mut letters = part.chars();
        if let Some(first) = letters.next() {
            joined.extend(first.to_uppercase());
            joined.push_str(letters.as_str());
        }
    }
    joined
}

/// Puts each plain word under the argument name in the same place. A word past the named ones, or
/// a name an option already gave, makes the command one Guard does not read.
fn place(arguments: &mut Map<String, Value>, names: &[&str], words: &[String]) -> Option<()> {
    if words.len() > names.len() {
        return None;
    }
    for (name, word) in names.iter().zip(words) {
        if arguments.insert((*name).to_owned(), json!(word)).is_some() {
            return None;
        }
    }
    Some(())
}

/// Whether a file the tool writes stays under the working directory, in no hidden folder. The
/// MCP server keeps its files in its own output folder; these tools write where they are told.
fn plain_output(path: &str) -> bool {
    !path.is_empty()
        && !path.contains(['\\', ':', '%'])
        && path.split('/').enumerate().all(|(index, part)| {
            (index == 0 && part == ".") || (!part.is_empty() && !part.starts_with(['.', '~']))
        })
}

/// A sign-in export must name a single plain file, not a directory path.
fn plain_sign_in_output(path: &str) -> bool {
    !path.contains('/') && plain_output(path)
}

#[cfg(test)]
#[path = "browser_cli_driver_tests.rs"]
mod tests;
