//! The arguments of `hol-guard browser status|asks|sites|grants|stop|state|forget-device`: `--guard-home`, `--json` and
//! `--yes` anywhere, then the subcommand and its own arguments.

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
    Status,
    /// The browser calls that wait for an answer.
    Asks,
    SitesList,
    SitesAllow(String),
    SitesBlock(String),
    SitesForget(String),
    GrantsList,
    GrantsRevoke(i64),
    /// One session by the id `status` shows, or every session.
    Stop(Option<String>),
    History,
    HistoryForget,
    ForgetDevice,
    /// Close the weekly note, or turn it on or off.
    WeeklyNote(WeeklyNote),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WeeklyNote {
    On,
    Off,
    Seen,
}

const USAGE: &str =
    "usage: hol-guard browser {status,asks,sites,grants,stop,state,forget-device,weekly-note} ...";

const HELP: &str =
    "usage: hol-guard browser {status,asks,sites,grants,stop,state,forget-device,weekly-note} ...

What Guard remembers about browser use, and removing it. The daemon owns every rule: which rows
are live, what a block or forget covers, and the one-use proofs. Each change previews first,
asks, then presents the preview's proof.

commands:
  status                 Show live browser sessions and how many grants are live
  asks                   List the browser calls that wait for your answer
  sites list             List saved site blocks and remembered site allows
  sites allow SITE       Say where a site is allowed: on its approval card, never from here
  sites block SITE       Block a site for every agent until you forget it
  sites forget SITE      Remove a site's block and every remembered allow on it
  grants list            List live browser grants and the time each has left
  grants revoke ID       Revoke one live browser grant
  stop SESSION           Stop one agent session's browser use for good
  stop --all             Stop every agent session's browser use for good
  state                  Print each browser session of the last 30 days as text
  state --forget         Remove that history
  forget-device          Remove every browser grant, the history and connected providers
  weekly-note on|off     Turn the weekly note on or off
  weekly-note seen       Close the weekly note that is showing

SESSION is the id status shows. A stop drops the browser connection, refuses every later browser
call of that session and removes its session grants. A new agent session starts afresh.

SITE is an origin such as https://shop.example.test, or a site such as example.test.

options:
  -h, --help             show this help message and exit
  --json                 Print the daemon answer as JSON
  --yes                  Apply a block, forget or revoke without asking
  --all                  With stop: every session
  --forget               With state: remove the history
";

pub(super) fn usage_line() -> &'static str {
    USAGE
}

/// Read `argv`, the arguments after `browser-state`.
pub(super) fn parse(argv: &[String]) -> Result<Parsed, String> {
    let mut guard_home = None;
    let mut json = false;
    let mut yes = false;
    let mut all = false;
    let mut forget = false;
    let mut words: Vec<&str> = Vec::new();
    let mut items = argv.iter();
    while let Some(item) = items.next() {
        match item.as_str() {
            "-h" | "--help" => return Ok(Parsed::Help(HELP.to_owned())),
            "--json" => json = true,
            "--yes" => yes = true,
            "--all" => all = true,
            "--forget" => forget = true,
            "--guard-home" => match items.next() {
                Some(home) if !home.is_empty() && !home.starts_with('-') => {
                    guard_home = Some(home.clone());
                }
                _ => return Err("argument --guard-home: expected one argument".to_owned()),
            },
            other => match other.strip_prefix("--guard-home=") {
                Some("") => return Err("argument --guard-home: expected one argument".to_owned()),
                Some(home) => guard_home = Some(home.to_owned()),
                None if other.starts_with('-') && other.len() > 1 => {
                    return Err(format!("unrecognized arguments: {other}"));
                }
                None => words.push(other),
            },
        }
    }
    let action = match (words.as_slice(), all, forget) {
        (["stop"], true, false) => Action::Stop(None),
        (["state"], false, true) => Action::HistoryForget,
        (_, true, _) => return Err("unrecognized arguments: --all".to_owned()),
        (_, _, true) => return Err("unrecognized arguments: --forget".to_owned()),
        (words, false, false) => action(words)?,
    };
    let changes = matches!(
        action,
        Action::SitesBlock(_)
            | Action::SitesForget(_)
            | Action::GrantsRevoke(_)
            | Action::HistoryForget
            | Action::ForgetDevice
    );
    if yes && !changes {
        return Err("unrecognized arguments: --yes".to_owned());
    }
    Ok(Parsed::Run(Command {
        guard_home,
        json,
        yes,
        action,
    }))
}

fn action(words: &[&str]) -> Result<Action, String> {
    match words {
        ["status"] => Ok(Action::Status),
        ["asks"] => Ok(Action::Asks),
        ["sites", "list"] => Ok(Action::SitesList),
        ["sites", "allow", site] => Ok(Action::SitesAllow((*site).to_owned())),
        ["sites", "block", site] => Ok(Action::SitesBlock((*site).to_owned())),
        ["sites", "forget", site] => Ok(Action::SitesForget((*site).to_owned())),
        ["grants", "list"] => Ok(Action::GrantsList),
        ["grants", "revoke", id] => id
            .parse::<i64>()
            .map(Action::GrantsRevoke)
            .map_err(|_| format!("argument decision_id: invalid int value: '{id}'")),
        ["state"] => Ok(Action::History),
        ["forget-device"] => Ok(Action::ForgetDevice),
        ["weekly-note", "on"] => Ok(Action::WeeklyNote(WeeklyNote::On)),
        ["weekly-note", "off"] => Ok(Action::WeeklyNote(WeeklyNote::Off)),
        ["weekly-note", "seen"] => Ok(Action::WeeklyNote(WeeklyNote::Seen)),
        ["weekly-note"] => Err("the following arguments are required: {on,off,seen}".into()),
        ["stop", session] => Ok(Action::Stop(Some((*session).to_owned()))),
        ["stop"] => Err("the following arguments are required: SESSION or --all".into()),
        ["sites", "allow" | "block" | "forget"] => {
            Err("the following arguments are required: site".into())
        }
        ["grants", "revoke"] => Err("the following arguments are required: decision_id".into()),
        ["sites"] => Err("the following arguments are required: {list,allow,block,forget}".into()),
        ["grants"] => Err("the following arguments are required: {list,revoke}".into()),
        [] => Err(
            "the following arguments are required: {status,asks,sites,grants,stop,state,forget-device,weekly-note}"
                .into(),
        ),
        _ => Err(format!("unrecognized arguments: {}", words.join(" "))),
    }
}
