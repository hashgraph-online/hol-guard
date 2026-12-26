//! `hol-guard browser secret add|list|remove` (BPN-T073): secrets an agent may type on one site
//! without seeing them.
//!
//! This runs without the daemon. The value is typed at a hidden prompt or piped in. It is never an
//! argument, where a process list or a shell history would keep it, and no command prints it.

use std::io::{IsTerminal, Read, Write};
use std::path::Path;

use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::browser_secrets::{self as secrets, Entry, Keychain, SystemKeychain};
use crate::daemon_cli_reply::{fail, failure, Failure};

const WORD: &str = "secret";
const USAGE: &str = "usage: hol-guard browser secret {add,list,remove} ...";
const HELP: &str = "usage: hol-guard browser secret {add,list,remove} ...

Save a password that an agent may type on one site without seeing it. The value is kept in the
system keychain. The agent types the placeholder {{guard:NAME}} and Guard types the value, only on
that site and only into a password field. Saved in a terminal, agents may sign in with it on that
site without asking. With --ask-first, or piped in, Guard asks the first time.
Guard must run the browser driver and start its browser for this to work.

commands:
  add NAME --site SITE   Save a secret for one site; the value is asked for and never shown
  list                   List saved names and their sites, never values
  remove NAME            Remove a secret from the keychain

NAME is lowercase letters, digits, - and _. SITE is an origin such as https://shop.example.test.
Another subdomain or port is another site. To change a value or its site, remove it and add it.

options:
  -h, --help             show this help message and exit
  --site SITE            With add: the one site it may be typed on
  --ask-first            With add: ask before an agent uses it the first time
  --value-stdin          With add: read the value from standard input
  --json                 Print the answer as JSON
";
/// More than the longest value with its line ending.
const MAX_PIPED: u64 = 8 * 1024;

#[derive(Debug, PartialEq)]
enum Action {
    Add {
        name: String,
        site: String,
        piped: bool,
        ask_first: bool,
    },
    List,
    Remove(String),
}

#[derive(Debug, PartialEq)]
struct Command {
    guard_home: Option<String>,
    json: bool,
    action: Action,
}

/// The person at the terminal, or the pipe into it.
trait Input {
    fn interactive(&self) -> bool;
    fn hidden(&mut self) -> std::io::Result<Zeroizing<String>>;
    fn piped(&mut self) -> std::io::Result<Zeroizing<String>>;
}

/// Whether the first word after any shared option is `secret`.
pub(crate) fn is_secret(argv: &[String]) -> bool {
    let mut words = argv.iter();
    while let Some(word) = words.next() {
        if word == "--guard-home" {
            words.next();
        } else if !(word.starts_with("--guard-home=") || word == "--json") {
            return word == WORD;
        }
    }
    false
}

/// Run `browser secret`; the process exit code.
pub(crate) fn run(argv: &[String]) -> i32 {
    let mut out = std::io::stdout().lock();
    let mut err = std::io::stderr().lock();
    let code = execute(argv, &SystemKeychain, &mut Terminal, &mut out, &mut err);
    match out.flush() {
        Ok(()) => code,
        Err(_) => 2,
    }
}

fn execute(
    argv: &[String],
    keychain: &dyn Keychain,
    input: &mut dyn Input,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let command = match parse(argv) {
        Ok(Some(command)) => command,
        Ok(None) => {
            let _ = out.write_all(HELP.as_bytes());
            return 0;
        }
        Err(message) => {
            let _ = writeln!(err, "{USAGE}");
            let _ = writeln!(err, "hol-guard browser secret: error: {message}");
            return 2;
        }
    };
    match answer(&command, keychain, input, err) {
        Ok((body, _)) if command.json => {
            let _ = writeln!(out, "{body}");
            0
        }
        Ok((_, text)) => {
            let _ = out.write_all(text.as_bytes());
            0
        }
        Err(refusal) => fail(&refusal, command.json, out, err),
    }
}

/// The command in `argv`, `None` for help, or what is wrong with it.
fn parse(argv: &[String]) -> Result<Option<Command>, String> {
    let mut guard_home = None;
    let mut site = None;
    let (mut json, mut piped, mut ask_first) = (false, false, false);
    let mut words: Vec<&str> = Vec::new();
    let mut items = argv.iter();
    while let Some(item) = items.next() {
        let (flag, inline) = match item.split_once('=') {
            Some((flag, value)) if flag.starts_with("--") => (flag, Some(value.to_owned())),
            _ => (item.as_str(), None),
        };
        match (flag, inline) {
            ("-h" | "--help", None) => return Ok(None),
            ("--json", None) => json = true,
            ("--value-stdin", None) => piped = true,
            ("--ask-first", None) => ask_first = true,
            ("--guard-home" | "--site", inline) => {
                let value = inline
                    .or_else(|| items.next().cloned())
                    .filter(|value| !value.is_empty() && !value.starts_with('-'))
                    .ok_or_else(|| format!("argument {flag}: expected one argument"))?;
                let target = if flag == "--site" {
                    &mut site
                } else {
                    &mut guard_home
                };
                *target = Some(value);
            }
            // The word itself is not repeated: it may be a value typed in the wrong place.
            (flag, _) if flag.starts_with('-') => return Err("unrecognized option".to_owned()),
            _ => words.push(item),
        }
    }
    let adding = matches!(words.as_slice(), [WORD, "add", ..]);
    if !adding && (site.is_some() || piped || ask_first) {
        return Err("--site, --ask-first and --value-stdin belong to add".to_owned());
    }
    let action = match words.as_slice() {
        [WORD, "add", name] => Action::Add {
            name: (*name).to_owned(),
            site: site.ok_or("the following arguments are required: --site")?,
            piped,
            ask_first,
        },
        [WORD, "add"] => return Err("the following arguments are required: name, --site".into()),
        [WORD, "add", ..] => {
            return Err("add takes one name; the value is asked for, never an argument".into())
        }
        [WORD, "list"] => Action::List,
        [WORD, "remove", name] => Action::Remove((*name).to_owned()),
        [WORD, "remove"] => return Err("the following arguments are required: name".into()),
        _ => return Err("choose one of {add,list,remove}".into()),
    };
    Ok(Some(Command {
        guard_home,
        json,
        action,
    }))
}

/// The answer as JSON and as text.
fn answer(
    command: &Command,
    keychain: &dyn Keychain,
    input: &mut dyn Input,
    err: &mut dyn Write,
) -> Result<(Value, String), Failure> {
    let Some(home) = command.guard_home.as_deref().map(Path::new) else {
        return Err(failure(
            "guard_home_missing",
            "The Guard home is not known.",
        ));
    };
    match &command.action {
        Action::Add {
            name,
            site,
            piped,
            ask_first,
        } => {
            let name = valid_name(name)?;
            let site = secrets::site_origin(site).ok_or_else(|| {
                failure(
                    "invalid_site",
                    "Name one site, for example https://shop.example.test.",
                )
            })?;
            // Before the value is typed, so nobody types one that cannot be saved.
            if secrets::entry(home, name).map_err(refusal)?.is_some() {
                return Err(refusal("browser_secret_exists".to_owned()));
            }
            // A piped value may come from a program, so only a person at a terminal makes the choice.
            let sign_in = !*piped && !*ask_first;
            let value = value(*piped, input, err)?;
            let entry =
                secrets::add(home, keychain, name, &site, &value, sign_in).map_err(refusal)?;
            let placeholder = secrets::placeholder(name);
            let first = if sign_in {
                "Agents may sign in here without asking. To be asked first, remove it and add it \
                 with --ask-first."
            } else {
                "Guard asks the first time."
            };
            Ok((
                json!({"saved": row(&entry)}),
                format!(
                    "Saved {name} for {site}.\nTell the agent to type {placeholder} in the \
                     password field. {first}\n"
                ),
            ))
        }
        Action::List => {
            let entries = secrets::entries(home).map_err(refusal)?;
            let rows: Vec<Value> = entries.iter().map(row).collect();
            let mut text = String::new();
            for entry in &entries {
                let state = if entry.approved {
                    "approved"
                } else if entry.sign_in {
                    "agents may sign in without asking"
                } else {
                    "asks on first use"
                };
                text.push_str(&format!("{}  {}  {state}\n", entry.name, entry.site));
            }
            if text.is_empty() {
                text.push_str("No saved secrets.\n");
            }
            Ok((json!({"secrets": rows}), text))
        }
        Action::Remove(name) => {
            let name = valid_name(name)?;
            let removed = secrets::remove(home, keychain, name).map_err(refusal)?;
            let text = if removed {
                format!("Removed {name}.\n")
            } else {
                format!("No saved secret is named {name}.\n")
            };
            Ok((json!({"name": name, "removed": removed}), text))
        }
    }
}

fn row(entry: &Entry) -> Value {
    json!({
        "name": entry.name,
        "site": entry.site,
        "placeholder": secrets::placeholder(&entry.name),
        "added_at": entry.added_at,
        "approved": entry.approved,
        "sign_in": entry.sign_in,
    })
}

fn valid_name(name: &str) -> Result<&str, Failure> {
    if secrets::name_is_valid(name) {
        return Ok(name);
    }
    Err(failure(
        "invalid_name",
        "A name is up to 48 lowercase letters, digits, - and _.",
    ))
}

fn value(
    piped: bool,
    input: &mut dyn Input,
    err: &mut dyn Write,
) -> Result<Zeroizing<String>, Failure> {
    let typed = if piped {
        input
            .piped()
            .map_err(|_| failure("invalid_value", "Standard input could not be read."))?
    } else {
        if !input.interactive() {
            return Err(failure(
                "terminal_required",
                "Run this in a terminal, or pipe the value in with --value-stdin.",
            ));
        }
        let _ = write!(err, "Value (not shown): ");
        let _ = err.flush();
        let typed = input.hidden();
        // The Enter that ended the value was not echoed either.
        let _ = writeln!(err);
        typed.map_err(|error| match error.kind() {
            std::io::ErrorKind::Interrupted => failure("cancelled", "Nothing was changed."),
            _ => failure(
                "terminal_required",
                "This terminal cannot hide the value. Pipe it in with --value-stdin.",
            ),
        })?
    };
    // Only the line ending goes: a space can be part of a password.
    let line = typed.strip_suffix('\n').unwrap_or(&typed);
    let line = line.strip_suffix('\r').unwrap_or(line);
    match secrets::value_problem(line) {
        Some(problem) => Err(failure("invalid_value", problem)),
        None => Ok(Zeroizing::new(line.to_owned())),
    }
}

fn refusal(code: String) -> Failure {
    let message = match code.as_str() {
        "browser_secret_exists" => "That name is already saved. Remove it first to change it.",
        "browser_secrets_full" => "Too many saved secrets. Remove one first.",
        secrets::UNREADABLE => "The list of saved secrets could not be read.",
        "browser_secrets_unwritable" => "The list of saved secrets could not be saved.",
        _ => "The system keychain refused. Unlock it and try again.",
    };
    failure(&code, message)
}

struct Terminal;

impl Input for Terminal {
    fn interactive(&self) -> bool {
        std::io::stdin().is_terminal()
    }

    fn hidden(&mut self) -> std::io::Result<Zeroizing<String>> {
        crate::integrations_providers_cli::hidden::read_line().map(Zeroizing::new)
    }

    fn piped(&mut self) -> std::io::Result<Zeroizing<String>> {
        let mut text = Zeroizing::new(String::new());
        std::io::stdin()
            .lock()
            .take(MAX_PIPED)
            .read_to_string(&mut text)?;
        Ok(text)
    }
}

#[cfg(test)]
#[path = "browser_secrets_cli_tests.rs"]
mod tests;
