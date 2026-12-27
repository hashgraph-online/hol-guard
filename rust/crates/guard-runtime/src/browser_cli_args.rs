//! The arguments of `hol-guard browser explain|report-prompt|why|connect|doctor`: the subcommand first,
//! then its options in any order. `--guard-home` and `-h/--help` go anywhere.

#[derive(Debug, PartialEq)]
pub(super) enum Parsed {
    Help(String),
    Run(Command),
}

#[derive(Debug, PartialEq)]
pub(super) struct Command {
    pub(super) guard_home: Option<String>,
    pub(super) json: bool,
    pub(super) action: Action,
}

#[derive(Debug, PartialEq)]
pub(super) enum Action {
    Explain {
        driver: String,
        tool: String,
        /// The `--args` text as given; `{}` when it was not.
        arguments: String,
        /// `--card`: print the approval card the call would get instead of the rule summary.
        card: bool,
    },
    ReportPrompt {
        request_id: String,
    },
    Why {
        /// A request id, or `last` for the newest stored browser approval.
        request_id: String,
    },
    Connect {
        driver: String,
        harness: String,
        /// An exact version to pin instead of the one Guard ships with.
        pin: Option<String>,
    },
    Doctor {
        /// Check only this AI tool; every tool with a driver entry when `None`.
        harness: Option<String>,
    },
}

const USAGE: &str =
    "usage: hol-guard browser {explain,report-prompt,why,connect,doctor,status,asks,sites,grants,secret,relay} ...";
const EXPLAIN_USAGE: &str =
    "usage: hol-guard browser explain --driver DRIVER --tool TOOL [--args TOOL_ARGUMENTS] [--card] [--json]";
const REPORT_USAGE: &str = "usage: hol-guard browser report-prompt REQUEST_ID [--json]";
const WHY_USAGE: &str = "usage: hol-guard browser why {REQUEST_ID,last} [--json]";
const CONNECT_USAGE: &str =
    "usage: hol-guard browser connect DRIVER --harness HARNESS [--pin VERSION] [--json]";
const DOCTOR_USAGE: &str = "usage: hol-guard browser doctor [--harness HARNESS] [--json]";

const HELP: &str =
    "usage: hol-guard browser {explain,report-prompt,why,connect,doctor,status,asks,sites,grants,secret,relay} ...

Inspect browser tool calls, sessions, remembered sites and grants.

commands:
  explain        Show the browser action, default decision and grant eligibility for one tool call
  report-prompt  Print an anonymized case skeleton for a browser review that should not have asked
  why            Explain why Guard asked about a browser call, and what would have kept it quiet
  connect        Preview connecting a browser driver to an AI tool and print the link to confirm it
  doctor         Check each connected browser driver and print the fix for each problem
  status         Show live browser sessions and how many grants are live
  asks           List the browser calls that wait for your answer
  sites          List, block or forget what Guard remembers for a site
  grants         List or revoke live browser grants
  secret         Save a password an agent may type on one site without seeing it
  relay          Relay a driver to a browser's debugging endpoint, Guard deciding (experimental)

Run hol-guard browser COMMAND --help for one command's options.
";

const EXPLAIN_HELP: &str =
    "usage: hol-guard browser explain --driver DRIVER --tool TOOL [--args TOOL_ARGUMENTS] [--card] [--json]

Show the browser action, default decision and grant eligibility for one tool call. Nothing is
written, and no saved approval, grant or setting is read.

options:
  -h, --help            show this help message and exit
  --driver DRIVER       Driver profile id, for example browser.playwright-mcp
  --tool TOOL           Tool name as the driver lists it
  --args TOOL_ARGUMENTS Tool arguments as a JSON object
  --card                Print the approval card the call would get, as plain text
  --json                Print the native answer as JSON
";

const REPORT_HELP: &str = "usage: hol-guard browser report-prompt REQUEST_ID [--json]

Print an anonymized case skeleton for a browser review that should not have asked. Every argument
value is a placeholder and every site is synthetic. Nothing is written or sent.

positional arguments:
  REQUEST_ID  The approval request id from the approval card

options:
  -h, --help  show this help message and exit
  --json      Print the native answer as JSON
";

const WHY_HELP: &str = "usage: hol-guard browser why {REQUEST_ID,last} [--json]

Explain why Guard asked about one stored browser call: the rule's action, the facts it used and
where each came from, and for every reason the smallest grant or setup change that would have kept
it quiet. Nothing is written or sent.

positional arguments:
  REQUEST_ID  The approval request id from the approval card, or last for the newest browser review

options:
  -h, --help  show this help message and exit
  --json      Print the native answer as JSON
";

const CONNECT_HELP: &str =
    "usage: hol-guard browser connect DRIVER --harness HARNESS [--pin VERSION] [--json]

Preview the MCP server entry that connects a browser driver to an AI tool, and print a signed HOL
Guard link where the user confirms it. Nothing is written from the terminal: the entry is added only
after the user confirms the preview in HOL Guard. The entry uses an isolated browser profile.
Guard pins the version it ships with unless --pin names another exact version; that version's card
says when it is younger than the 7-day cool-down or came from another publisher.

positional arguments:
  DRIVER             browser.playwright-mcp or browser.chrome-devtools-mcp (or playwright,
                     chrome-devtools)

options:
  -h, --help         show this help message and exit
  --harness HARNESS  claude-code, codex or cursor
  --pin VERSION      an exact published version to pin, such as 1.2.3
  --json             Print the preview and link as JSON
";

const DOCTOR_HELP: &str = "usage: hol-guard browser doctor [--harness HARNESS] [--json]

Check each AI tool that has a browser driver entry: the entry is there, it pins an exact version,
it keeps the driver's temporary browser profile, Guard's hooks are installed, the tool was
restarted after connect, and Guard's approval center is running. Each failed check prints its fix.
Exits 1 when a check fails. Nothing is written.

options:
  -h, --help         show this help message and exit
  --harness HARNESS  check only claude-code, codex or cursor
  --json             Print the checks as JSON
";

/// The words of one command line, with `--name=value` split into two.
struct Words<'a> {
    items: std::slice::Iter<'a, String>,
    pending: Option<String>,
}

impl Words<'_> {
    fn next(&mut self) -> Option<String> {
        self.pending.take().or_else(|| self.items.next().cloned())
    }

    /// The value after an option. `--args` may hold any text, so only a missing value fails.
    fn value(&mut self, option: &str) -> Result<String, String> {
        match self.next() {
            Some(value) if option == "--args" || !(value.starts_with('-') && value.len() > 1) => {
                Ok(value)
            }
            _ => Err(format!("argument {option}: expected one argument")),
        }
    }
}

#[derive(Default)]
struct Seen {
    guard_home: Option<String>,
    json: bool,
    driver: Option<String>,
    tool: Option<String>,
    arguments: Option<String>,
    card: bool,
    harness: Option<String>,
    pin: Option<String>,
    positionals: Vec<String>,
}

fn allowed(command: &str, option: &str) -> bool {
    match option {
        "--json" | "--guard-home" => true,
        "--driver" | "--tool" | "--args" | "--card" => command == "explain",
        "--harness" => command == "connect" || command == "doctor",
        "--pin" => command == "connect",
        _ => false,
    }
}

/// Read `argv`, the arguments after `browser`. An error carries the usage line to print with it.
pub(super) fn parse(argv: &[String]) -> Result<Parsed, (&'static str, String)> {
    let mut seen = Seen::default();
    let mut command: Option<String> = None;
    let mut help = false;
    let mut words = Words {
        items: argv.iter(),
        pending: None,
    };
    while let Some(word) = words.next() {
        if word == "-h" || word == "--help" {
            help = true;
            continue;
        }
        let (option, inline) = match word.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name.to_owned(), Some(value)),
            _ => (word.clone(), None),
        };
        if !(option.starts_with('-') && option.len() > 1) {
            if command.is_none() {
                command = Some(word);
            } else {
                seen.positionals.push(word);
            }
            continue;
        }
        let name = command.as_deref().unwrap_or("");
        if !allowed(name, &option) {
            return Err((usage(name), format!("unrecognized arguments: {word}")));
        }
        if let Some(value) = inline {
            words.pending = Some(value.to_owned());
        }
        let usage = usage(name);
        match option.as_str() {
            "--json" => seen.json = true,
            "--card" => seen.card = true,
            "--guard-home" => seen.guard_home = Some(words.value(&option).map_err(|e| (usage, e))?),
            "--driver" => seen.driver = Some(words.value(&option).map_err(|e| (usage, e))?),
            "--tool" => seen.tool = Some(words.value(&option).map_err(|e| (usage, e))?),
            "--harness" => seen.harness = Some(words.value(&option).map_err(|e| (usage, e))?),
            "--pin" => seen.pin = Some(words.value(&option).map_err(|e| (usage, e))?),
            _ => seen.arguments = Some(words.value(&option).map_err(|e| (usage, e))?),
        }
    }
    if help {
        let text = match command.as_deref() {
            Some("explain") => EXPLAIN_HELP,
            Some("report-prompt") => REPORT_HELP,
            Some("why") => WHY_HELP,
            Some("connect") => CONNECT_HELP,
            Some("doctor") => DOCTOR_HELP,
            _ => HELP,
        };
        return Ok(Parsed::Help(text.to_owned()));
    }
    match command.as_deref() {
        None => Err((
            USAGE,
            "the following arguments are required: command".to_owned(),
        )),
        Some("explain") => explain(seen),
        Some("report-prompt") => report(seen),
        Some("why") => why(seen),
        Some("connect") => connect(seen),
        Some("doctor") => doctor(seen),
        Some(other) => Err((
            USAGE,
            format!("argument command: invalid choice: '{other}'"),
        )),
    }
}

fn usage(command: &str) -> &'static str {
    match command {
        "explain" => EXPLAIN_USAGE,
        "report-prompt" => REPORT_USAGE,
        "why" => WHY_USAGE,
        "connect" => CONNECT_USAGE,
        "doctor" => DOCTOR_USAGE,
        _ => USAGE,
    }
}

fn explain(seen: Seen) -> Result<Parsed, (&'static str, String)> {
    if let Some(extra) = seen.positionals.first() {
        return Err((EXPLAIN_USAGE, format!("unrecognized arguments: {extra}")));
    }
    let missing: Vec<&str> = [("--driver", &seen.driver), ("--tool", &seen.tool)]
        .iter()
        .filter(|(_, value)| value.is_none())
        .map(|(name, _)| *name)
        .collect();
    if !missing.is_empty() {
        let message = format!(
            "the following arguments are required: {}",
            missing.join(", ")
        );
        return Err((EXPLAIN_USAGE, message));
    }
    Ok(Parsed::Run(Command {
        guard_home: seen.guard_home,
        json: seen.json,
        action: Action::Explain {
            driver: seen.driver.unwrap_or_default(),
            tool: seen.tool.unwrap_or_default(),
            arguments: seen.arguments.unwrap_or_else(|| "{}".to_owned()),
            card: seen.card,
        },
    }))
}

fn report(mut seen: Seen) -> Result<Parsed, (&'static str, String)> {
    if seen.positionals.len() > 1 {
        let extra = seen.positionals[1..].join(" ");
        return Err((REPORT_USAGE, format!("unrecognized arguments: {extra}")));
    }
    let Some(request_id) = seen.positionals.pop() else {
        let message = "the following arguments are required: request_id".to_owned();
        return Err((REPORT_USAGE, message));
    };
    Ok(Parsed::Run(Command {
        guard_home: seen.guard_home,
        json: seen.json,
        action: Action::ReportPrompt { request_id },
    }))
}

fn why(mut seen: Seen) -> Result<Parsed, (&'static str, String)> {
    if seen.positionals.len() > 1 {
        let extra = seen.positionals[1..].join(" ");
        return Err((WHY_USAGE, format!("unrecognized arguments: {extra}")));
    }
    let Some(request_id) = seen.positionals.pop() else {
        let message = "the following arguments are required: request_id".to_owned();
        return Err((WHY_USAGE, message));
    };
    Ok(Parsed::Run(Command {
        guard_home: seen.guard_home,
        json: seen.json,
        action: Action::Why { request_id },
    }))
}

fn connect(mut seen: Seen) -> Result<Parsed, (&'static str, String)> {
    if seen.positionals.len() > 1 {
        let extra = seen.positionals[1..].join(" ");
        return Err((CONNECT_USAGE, format!("unrecognized arguments: {extra}")));
    }
    let Some(driver) = seen.positionals.pop() else {
        let message = "the following arguments are required: driver".to_owned();
        return Err((CONNECT_USAGE, message));
    };
    let Some(harness) = seen.harness else {
        let message = "the following arguments are required: --harness".to_owned();
        return Err((CONNECT_USAGE, message));
    };
    Ok(Parsed::Run(Command {
        guard_home: seen.guard_home,
        json: seen.json,
        action: Action::Connect {
            driver,
            harness,
            pin: seen.pin,
        },
    }))
}

fn doctor(seen: Seen) -> Result<Parsed, (&'static str, String)> {
    if !seen.positionals.is_empty() {
        let extra = seen.positionals.join(" ");
        return Err((DOCTOR_USAGE, format!("unrecognized arguments: {extra}")));
    }
    Ok(Parsed::Run(Command {
        guard_home: seen.guard_home,
        json: seen.json,
        action: Action::Doctor {
            harness: seen.harness,
        },
    }))
}
