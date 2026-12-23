//! The arguments of `hol-guard integrations list|status|connect|disconnect|test|settings`: the
//! subcommand first, then its provider id and options in any order. `--guard-home` and
//! `-h/--help` go anywhere.

/// What a parsed command line asks for.
#[derive(Debug, PartialEq)]
pub(super) enum Parsed {
    Help(String),
    Run(Command),
}

#[derive(Debug, PartialEq)]
pub(super) struct Command {
    pub(super) guard_home: Option<String>,
    pub(super) json: bool,
    pub(super) yes: bool,
    pub(super) action: Action,
}

#[derive(Debug, PartialEq)]
pub(super) enum Action {
    List,
    Status(String),
    Connect {
        provider: String,
        key_stdin: bool,
        shares: Vec<String>,
    },
    Disconnect(String),
    Test {
        provider: String,
        origin: String,
        capability: String,
    },
    Settings {
        provider: String,
        change: SettingsChange,
    },
}

/// What `settings` asks to change; the daemon's current rows fill in the rest.
#[derive(Debug, Default, PartialEq)]
pub(super) struct SettingsChange {
    pub(super) effects: Vec<(String, String)>,
    pub(super) require_fresh: Vec<(String, String)>,
    pub(super) enforce_blocks: Option<bool>,
    /// `None` keeps the shared opt-in facts as they are.
    pub(super) shares: Option<Vec<String>>,
    pub(super) no_opt_in: bool,
}

pub(super) const DEFAULT_CAPABILITY: &str = "browser.origin-reputation";

const USAGE: &str =
    "usage: hol-guard integrations {list,status,connect,disconnect,test,settings} ...";

const HELP: &str = "usage: hol-guard integrations {list,status,connect,disconnect,test,settings} ...

Connect, test and configure provider integrations. The daemon owns every rule: which providers
ship, what each one is sent, the one-use proofs, key storage and the lookup itself. Each change
previews first, asks, then presents the preview's proof. The key is never an argument.

commands:
  list                         List the providers this Guard ships and their state
  status PROVIDER              Show one provider's connection, shares and settings
  connect PROVIDER             Connect a provider with your own key
      --key-stdin              Read the key as one line from standard input
      --share FACT             Also share an opt-in fact the provider offers (repeatable)
  disconnect PROVIDER          Disconnect a provider and delete its key
  test PROVIDER --origin URL   Run one live lookup for a public origin; the answer is not stored
      --capability NAME        Capability (default: browser.origin-reputation)
  settings PROVIDER            Change what a connected provider's signals may do
      --effect CAPABILITY LEVEL      observe, tighten or enforce (repeatable)
      --require-fresh CAPABILITY on|off
                                     Require a fresh provider answer first (repeatable)
      --enforce-blocks on|off  on: a danger answer blocks for every capability (enforce);
                               off: lowers enforce to tighten
      --share FACT             Set the opt-in facts to share (default: keep the current set)
      --no-opt-in              Share no opt-in facts

PROVIDER is a provider id, for example provider.exampleshield.

options:
  -h, --help                   show this help message and exit
  --json                       Print the daemon answer as JSON
  --yes                        Connect, disconnect or apply settings without asking after the preview
";

pub(super) fn usage_line() -> &'static str {
    USAGE
}

/// The words of one command line, with `--name=value` split into two.
struct Words<'a> {
    items: std::slice::Iter<'a, String>,
    pending: Option<String>,
}

impl Words<'_> {
    fn next(&mut self) -> Option<String> {
        self.pending.take().or_else(|| self.items.next().cloned())
    }

    /// The value after an option, which may not look like another option.
    fn value(&mut self, option: &str) -> Result<String, String> {
        match self.next() {
            Some(value) if !(value.starts_with('-') && value.len() > 1) => Ok(value),
            _ => Err(format!("argument {option}: expected one argument")),
        }
    }

    fn pair(&mut self, option: &str) -> Result<(String, String), String> {
        let missing = || format!("argument {option}: expected 2 arguments");
        let first = self.value(option).map_err(|_| missing())?;
        let second = self.value(option).map_err(|_| missing())?;
        Ok((first, second))
    }
}

#[derive(Default)]
struct Seen {
    guard_home: Option<String>,
    json: bool,
    yes: bool,
    key_stdin: bool,
    shares: Option<Vec<String>>,
    origin: Option<String>,
    capability: Option<String>,
    change: SettingsChange,
    positionals: Vec<String>,
}

/// Which options each subcommand takes, beyond `--json` and `--guard-home`.
fn allowed(command: &str, option: &str) -> bool {
    match option {
        "--json" | "--guard-home" => true,
        "--yes" => matches!(command, "connect" | "disconnect" | "settings"),
        "--key-stdin" => command == "connect",
        "--share" => matches!(command, "connect" | "settings"),
        "--origin" | "--capability" => command == "test",
        "--effect" | "--require-fresh" | "--enforce-blocks" | "--no-opt-in" => {
            command == "settings"
        }
        _ => false,
    }
}

/// Read `argv`, the arguments after `integrations-providers`.
pub(super) fn parse(argv: &[String]) -> Result<Parsed, String> {
    if argv.iter().any(|word| word == "-h" || word == "--help") {
        return Ok(Parsed::Help(HELP.to_owned()));
    }
    // Options may come before the command word: the forwarder puts `--guard-home` first.
    let mut leading: Vec<String> = Vec::new();
    let mut index = 0;
    while let Some(word) = argv.get(index) {
        if !(word.starts_with('-') && word.len() > 1) {
            break;
        }
        leading.push(word.clone());
        index += 1;
        if word == "--guard-home" {
            if let Some(value) = argv.get(index) {
                leading.push(value.clone());
                index += 1;
            }
        }
    }
    let Some(command) = argv.get(index) else {
        return Err("the following arguments are required: command".to_owned());
    };
    let command = command.as_str();
    leading.extend(argv[index + 1..].iter().cloned());
    let rest = leading.as_slice();
    if !matches!(
        command,
        "list" | "status" | "connect" | "disconnect" | "test" | "settings"
    ) {
        return Err(format!("argument command: invalid choice: '{command}'"));
    }
    let seen = read_words(command, rest)?;
    action(command, seen)
}

fn read_words(command: &str, rest: &[String]) -> Result<Seen, String> {
    let mut seen = Seen::default();
    let mut words = Words {
        items: rest.iter(),
        pending: None,
    };
    while let Some(word) = words.next() {
        let (option, inline) = match word.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name.to_owned(), Some(value)),
            _ => (word.clone(), None),
        };
        if !(option.starts_with('-') && option.len() > 1) {
            seen.positionals.push(word);
            continue;
        }
        if !allowed(command, &option) {
            return Err(format!("unrecognized arguments: {word}"));
        }
        if let Some(value) = inline {
            if value.is_empty() {
                return Err(format!("argument {option}: expected one argument"));
            }
            words.pending = Some(value.to_owned());
        }
        option_value(&mut seen, &mut words, &option)?;
    }
    Ok(seen)
}

fn option_value(seen: &mut Seen, words: &mut Words<'_>, option: &str) -> Result<(), String> {
    match option {
        "--json" => seen.json = true,
        "--yes" => seen.yes = true,
        "--key-stdin" => seen.key_stdin = true,
        "--no-opt-in" => seen.change.no_opt_in = true,
        "--guard-home" => seen.guard_home = Some(words.value(option)?),
        "--origin" => seen.origin = Some(words.value(option)?),
        "--capability" => seen.capability = Some(words.value(option)?),
        "--share" => {
            let fact = words.value(option)?;
            seen.shares.get_or_insert_with(Vec::new).push(fact);
        }
        "--effect" => seen.change.effects.push(words.pair(option)?),
        "--require-fresh" => seen.change.require_fresh.push(words.pair(option)?),
        _ => {
            let value = words.value(option)?;
            seen.change.enforce_blocks = Some(match value.as_str() {
                "on" => true,
                "off" => false,
                _ => {
                    return Err(format!(
                        "argument --enforce-blocks: invalid choice: '{value}' (choose from 'on', 'off')"
                    ))
                }
            });
        }
    }
    Ok(())
}

fn action(command: &str, mut seen: Seen) -> Result<Parsed, String> {
    let wanted = usize::from(command != "list");
    if seen.positionals.len() < wanted {
        return Err("the following arguments are required: provider".to_owned());
    }
    if seen.positionals.len() > wanted {
        return Err(format!(
            "unrecognized arguments: {}",
            seen.positionals[wanted..].join(" ")
        ));
    }
    let provider = seen.positionals.pop().unwrap_or_default();
    let action = match command {
        "list" => Action::List,
        "status" => Action::Status(provider),
        "connect" => Action::Connect {
            provider,
            key_stdin: seen.key_stdin,
            shares: seen.shares.take().unwrap_or_default(),
        },
        "disconnect" => Action::Disconnect(provider),
        "test" => {
            let Some(origin) = seen.origin.take() else {
                return Err("the following arguments are required: --origin".to_owned());
            };
            let capability = seen
                .capability
                .take()
                .unwrap_or_else(|| DEFAULT_CAPABILITY.to_owned());
            Action::Test {
                provider,
                origin,
                capability,
            }
        }
        _ => {
            let mut change = std::mem::take(&mut seen.change);
            change.shares = seen.shares.take();
            Action::Settings { provider, change }
        }
    };
    Ok(Parsed::Run(Command {
        guard_home: seen.guard_home,
        json: seen.json,
        yes: seen.yes,
        action,
    }))
}
