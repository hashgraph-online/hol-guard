//! What a script launched by an interpreter does, read from its source.
//!
//! The sandbox, not this scan, bounds what a contained script can do. The
//! scan predicts fit: a script that needs the network keeps its review instead
//! of failing inside a sandbox that withholds the network, and a script that
//! pairs a credential store with the network is blocked. It can only raise a
//! decision. An absent, unreadable, oversized or unrecognized script changes
//! nothing; a local module that cannot be read is left out of its graph.

use std::collections::{BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;
use source_lines::{code_line_views, code_lines};

mod argv;
mod brokered;
mod entry_harm;
pub(in crate::pretool) use brokered::carries_network;
pub use brokered::{register_network_broker_probe, NetworkBrokerProbe};
mod compiled_modules;
mod constant_import;
mod destructive_git;
pub(in crate::pretool) mod docstrings;
pub(in crate::pretool) mod fed;
pub(in crate::pretool) mod fed_folder;
pub(in crate::pretool) mod host_reach;
mod launch;
pub(in crate::pretool) mod launched_jobs;
pub(in crate::pretool) mod linked_modules;
mod local_servers;
mod loopback;
mod loopback_bases;
mod loopback_clients;
mod node_comments;
mod pure_urllib;
mod python_comments;
mod python_path_entries;
mod workspace_imports;
pub(in crate::pretool) use workspace_imports::clean_within;
mod python_search_paths;
pub(in crate::pretool) mod read_only;
pub(in crate::pretool) mod screen_cache;
mod script_arguments;
mod source_lines;
mod system_files;

pub(in crate::pretool) use destructive_git::{
    discards_work, keeps_destructive_git_review, programs_add_a_worktree,
    shell_text_spells_destructive_git, text_spells_destructive_git,
};
pub(in crate::pretool) use system_files::{keeps_system_file_review, text_names_system_file};

pub(crate) use argv::{argv_script, ArgvScript};

pub(in crate::pretool) use entry_harm::{
    changes_by_another_name, is_interpreter, keeps_unsafe_inline_code, reads_fed_code_in_full,
    runs_standard_input, runs_what_it_changed,
};

use super::{read_paths, PathContext};
use crate::CanonicalCommandV1;
use guard_contracts::PreToolResultV1;
use launch::{Fed, Program, Stdin};
#[cfg_attr(not(unix), allow(unused_imports))]
pub(crate) use local_servers::node_options;
pub(crate) use loopback::launch_loopback_ports;

const MAX_FILE_BYTES: usize = 256 * 1024;
const MAX_TOTAL_BYTES: usize = 1024 * 1024;
const MAX_FILES: usize = 32;
const MAX_MANIFEST_BYTES: usize = 64 * 1024;

const NODE_EXTENSIONS: &[&str] = &["js", "mjs", "cjs", "jsx", "ts", "mts", "cts", "tsx"];

/// Node and Python options that take their value as the next argument.
pub(in crate::pretool) const NODE_VALUE_OPTIONS: &[&str] = &[
    "-r",
    "--require",
    "--import",
    "--loader",
    "--experimental-loader",
    "-C",
    "--conditions",
    "--env-file",
    "--input-type",
    "--title",
    "--inspect-port",
];
pub(in crate::pretool) const PYTHON_VALUE_OPTIONS: &[&str] =
    &["-W", "-X", "--check-hash-based-pycs"];

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(in crate::pretool) enum Language {
    Python,
    Node,
}

/// Network clients a script imports or calls.
static PYTHON_NETWORK: LazyLock<Regex> = LazyLock::new(|| {
    let clients = "socket|ssl|http|urllib|urllib3|requests|httpx|aiohttp|websocket|websockets|smtplib|ftplib|poplib|imaplib|telnetlib|xmlrpc|paramiko|asyncssh|pycurl|httplib2|boto3|botocore|googleapiclient|google\\.cloud|google\\.analytics|google\\.auth\\.transport|openai|anthropic|grpc|kubernetes|psycopg|psycopg2|pymysql|MySQLdb|redis|pymongo|slack_sdk|github|gql|stripe";
    // `from client import x`, or `client` anywhere in an `import a, b` list,
    // at the start of a line or after the colon of `if x: import client`.
    Regex::new(&format!(
        r"(?m)(?:^|:)[ \t]*(?:from[ \t]+(?:{clients})(?:\W|\z)|import[ \t]+(?:[\w.]+(?:[ \t]+as[ \t]+\w+)?[ \t]*,[ \t]*)*(?:{clients})(?:\W|\z))"
    ))
    .unwrap()
});
/// Stream and server calls that open a socket without importing a client.
static PYTHON_ASYNC_NETWORK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:open_connection|open_unix_connection|start_server|start_unix_server|create_connection|create_datagram_endpoint|create_server|create_unix_connection|create_unix_server)\b").unwrap()
});

fn python_network(code: &str) -> bool {
    python_network_after(&pure_urllib::set_aside(code))
}

/// Whether `code` names a network client, counting the parse-only parts of
/// `urllib` as no client even when the script also looks modules up
/// dynamically ([`pure_urllib::set_aside_named`]).
fn python_names_network(code: &str) -> bool {
    python_network_after(&pure_urllib::set_aside_named(code))
}

fn python_network_after(code: &str) -> bool {
    PYTHON_NETWORK.is_match(code)
        || PYTHON_NETWORK.is_match(&constant_import::as_statements(code))
        || PYTHON_ASYNC_NETWORK.is_match(code)
}
static NODE_NETWORK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)["'](?:node:)?(?:https?|http2|net|tls|dgram|dns|undici|axios|node-fetch|got|ky|ws|superagent|request|socket\.io-client|ssh2|nodemailer|ftp|basic-ftp|pg|mysql2?|mongodb|ioredis|redis|openai|googleapis|google-auth-library|aws-sdk|octokit|stripe|@google-cloud/[^"']*|@google-analytics/[^"']*|@aws-sdk/[^"']*|@anthropic-ai/[^"']*|@octokit/[^"']*|@slack/[^"']*)(?:["']|/[^"']*["'])|\bfetch\s*\(|\bXMLHttpRequest\b|\bnew\s+WebSocket\b|\bEventSource\b|\bsendBeacon\b|\bBun\s*\.\s*(?:connect|listen|serve)\b|\bDeno\s*\.\s*(?:connect|listen|serve)\b"#,
    )
    .unwrap()
});

/// Credential stores that ordinary scripts reach through a client library,
/// never by naming the file: private keys, cloud credential files, browser
/// password and cookie databases, keychains and wallets. Configuration files
/// that legitimately carry a token (`.netrc`, `.npmrc`, kube config) are not
/// listed, so a script that authenticates with one is not blocked.
static CREDENTIAL_STORE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:^|\W)id_(?:rsa|dsa|ecdsa|ed25519)(?:[^.\w]|$)|\.aws/credentials|\.aws["']\s*[,/]\s*["']credentials|\.gnupg(?:\W|\z)|private-keys-v1\.d|(?:default|profile [0-9]+)/(?:cookies|login data|web data)(?:\W|\z)|cookies\.sqlite|logins\.json|key4\.db|keychains/|\.keychain(?:-db)?(?:\W|\z)|wallet\.dat|\.ethereum/keystore|solana/id\.json|/etc/shadow(?:\W|\z)"#,
    )
    .unwrap()
});

static NODE_RELATIVE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)["'](\.{1,2}/[^"'\n]+)["']"#)
        .unwrap()
});
// An import starts a line or follows a `:` of an inline suite
// (`if True: import helper`) or a `;` that ends a statement before it.
static PYTHON_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    // A parenthesized name list may span lines, and a backslash continues
    // either list onto the next line, so both stay in the capture. A comment
    // inside the parentheses runs to its line end, so a `)` in it does not
    // close the list early.
    Regex::new(r"(?m)(?:^|[:;])[ \t]*(?:from[ \t]+(\.*)([\w.]*)[ \t]+import[ \t]+(\((?:[^)#]|#[^\n]*)*\)|(?:[\w, \t*]|\\\r?\n)+)|import[ \t]+((?:[\w., \t]|\\\r?\n)+))")
        .unwrap()
});

#[derive(Default)]
pub(super) struct Findings {
    /// Imports or calls a network client, or may reach one through a
    /// dynamic lookup.
    pub(super) network: bool,
    /// Names a network client: `network` without the clients a program
    /// could only reach through a dynamic lookup. A sandbox that withholds
    /// the network leaves such a program none, so where the program runs is
    /// decided on this; whether it may send what it reads is not.
    pub(super) names_network: bool,
    /// Names a credential store by path.
    pub(super) credential_store: bool,
    /// For inline Node source or a Node script in the working directory whose
    /// only network use is loopback HTTP, the literal ports the workspace
    /// sandbox grants it.
    pub(super) loopback: Option<BTreeSet<u16>>,
    /// Python fed on standard input as text that reaches past the
    /// workspace, itself or through a local module it imports
    /// (`host_reach`).
    pub(super) host_reach: bool,
    /// Host reach by any means but code loaded under a computed name, or
    /// through a local module the graph left unread.
    pub(super) host_reach_beyond_dynamic_code: bool,
    /// Host reach by any means but code loaded under a computed name, what
    /// the text of an imported local module says (code run from a string, a
    /// string that is only a symbol), or a module the graph left unread; the
    /// program's own text is held to `host_reach_beyond_dynamic_code`.
    pub(super) host_reach_beyond_library_symbols: bool,
    /// The program's own `host_reach`, or a local module's beyond its text.
    pub(super) host_reach_kept: bool,
    /// The program's own `host_reach_beyond_dynamic_code`.
    pub(super) own_reach_beyond_dynamic_code: bool,
    /// The program's source and the local modules read with it.
    pub(super) sources: Vec<String>,
    /// The language the program is written in.
    pub(super) language: Option<Language>,
    /// Every local module the program imports was read with it. A graph cut
    /// short at its file or depth limit leaves a module that still runs.
    pub(super) complete: bool,
}

/// What each script this command launches does, one entry per program whose
/// source could be read: a script file, inline source (`-c`, `-e`), or a
/// program fed on standard input from a heredoc, a local file redirect or a
/// `cat <file> |` pipe. A program fed to an interpreter inside a container
/// or pod (`kubectl exec … -- node -`) is read too, without its imports.
pub(super) fn assess(model: &CanonicalCommandV1, context: PathContext<'_>) -> Vec<Findings> {
    assess_programs(model, context, true)
}

/// The command's text and segments, in a verified path context. The command
/// model leaves a heredoc or an input redirect uncertain; the shell structure
/// parse reads both, so a program fed that way is read too.
fn structure(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<(String, Vec<crate::CommandSegmentV1>)> {
    if !read_paths::verified_path_context(context.home_dir, context.cwd) {
        return None;
    }
    if model.confidence == "exact" {
        return Some((model.normalized_text.clone(), model.segments.clone()));
    }
    text_structure(&model.normalized_text, context)
}

/// Whether `text`, read the way an uncertain command is read above, is
/// commands this scan models exactly.
pub(crate) fn models_exactly(text: &str, context: PathContext<'_>) -> bool {
    read_paths::verified_path_context(context.home_dir, context.cwd)
        && text_structure(text, context).is_some()
}

fn text_structure(
    text: &str,
    context: PathContext<'_>,
) -> Option<(String, Vec<crate::CommandSegmentV1>)> {
    let parse = |text: &str| {
        let structured = crate::critical_floor_context::parse_floor_command(
            text,
            context.cwd.map(Path::new),
            context.home_dir.map(Path::new),
        );
        (structured.confidence == "exact" && structured.wrapper_chain.is_empty())
            .then_some((structured.normalized_text, structured.segments))
    };
    parse(text)
        .or_else(|| {
            (!background_moves_shell(text)).then_some(())?;
            parse(&sequential_jobs(text)?)
        })
        .or_else(|| parse(crate::native_command_controls::launcher_body(text)?))
        .or_else(|| parse(&launched_jobs::without_launchers(text)?))
}

/// The text of a command whose only unreadable part is the `&` that
/// backgrounds it.
///
/// Backgrounding runs exactly the programs the foreground text names, which is
/// how the floor above already reads it: `node server.js &` runs the file
/// `node server.js` runs, in this directory and as this user. The parser
/// leaves a background job uncertain, so the launch lost its segments and with
/// them the script file it names, and an interpreter with no file left looked
/// like a program nobody read. A `&` anywhere else joins two commands
/// (`&&`), separates jobs, or belongs to a redirect such as `2>&1`, and none
/// of those is answered by dropping it, so only a single trailing one is read
/// this way.
pub(crate) fn foreground_job(text: &str) -> Option<&str> {
    let stripped = text.trim_end().strip_suffix('&')?;
    // `cmd foo\&` passes a literal `&` and runs in the foreground. The
    // backslashes in front of the `&` have to pair off for it to be the
    // operator that backgrounds the command, so an odd run of them leaves the
    // text as it arrived.
    if stripped
        .chars()
        .rev()
        .take_while(|value| *value == '\\')
        .count()
        % 2
        == 1
    {
        return None;
    }
    let body = stripped.trim_end();
    (!body.is_empty() && !body.contains('&')).then_some(body)
}

/// The command list with every job-ending `&` read as the `;` that ends a
/// foreground command, or `None` when the text has no such `&`.
///
/// `node server.js & echo started` starts the server and prints a line: the
/// programs `node server.js; echo started` runs, in the same directory and as
/// the same user. The parser leaves any background job uncertain, so a launch
/// followed by another command lost its segments, and the interpreter looked
/// like a program nobody read, exactly as the trailing `&` above once did.
/// The jobs are found by the parser's own split, so a quoted `&`, the `&&` of
/// a list and the `&` of a redirect such as `2>&1` stay what they are.
pub(crate) fn sequential_jobs(text: &str) -> Option<String> {
    let (mut chars, separators) = job_separators(text)?;
    let last = *separators.last()?;
    let trailing = chars[last + 1..].iter().all(|c| c.is_whitespace());
    for &index in &separators {
        chars[index] = ';';
    }
    if trailing {
        chars.truncate(last);
    }
    let list: String = chars.into_iter().collect();
    let list = list.trim();
    (!list.is_empty()).then(|| list.to_owned())
}

/// Whether a job that runs before another one could change the shell the
/// later one runs in, were it read in the foreground.
///
/// A background job runs in a subshell, so `cd app && npm start & curl ...`
/// leaves `curl` in the starting directory. Read as a list, the `cd` would
/// move every command after it, and the paths those commands name would
/// resolve somewhere the shell never looks. Any such builtin or assignment in
/// command position ahead of the last job keeps the text uncertain.
fn background_moves_shell(text: &str) -> bool {
    let Some((chars, separators)) = job_separators(text) else {
        return false;
    };
    let ahead = separators
        .iter()
        .copied()
        .filter(|&index| !chars[index + 1..].iter().all(|c| c.is_whitespace()))
        .max()
        .unwrap_or(0);
    let prefix: String = chars[..ahead].iter().collect();
    // Splitting ignores quoting, so it can only add candidate command words,
    // never hide one that follows a real separator.
    prefix
        .split([';', '&', '|', '(', ')', '{', '}', '\n'])
        .any(|command| command_word(command).is_some_and(moves_shell))
}

/// The word in command position of one simple command, past reserved words
/// and the `command` and `builtin` wrappers that still run the builtin.
fn command_word(command: &str) -> Option<&str> {
    let mut wrapped = false;
    command.split_whitespace().find(|word| {
        if matches!(*word, "command" | "builtin" | "time") {
            wrapped = true;
            return false;
        }
        // `command -p cd` and `time -p cd` still run the builtin.
        if wrapped && word.starts_with('-') {
            return false;
        }
        !matches!(
            *word,
            "!" | "if" | "then" | "else" | "elif" | "do" | "while" | "until"
        )
    })
}

fn moves_shell(word: &str) -> bool {
    // The shell strips quotes and escapes before it looks a builtin up, and a
    // substitution can expand to one, so `'cd'`, `c\d` and `$(echo cd)` may
    // all move the shell. Such a word is not unquoted here; it stays uncertain.
    word.contains(['\'', '"', '\\', '`', '$'])
        || matches!(
            word,
            "cd" | "pushd"
                | "popd"
                | "source"
                | "."
                | "set"
                | "shopt"
                | "umask"
                | "export"
                | "unset"
                | "alias"
                | "declare"
                | "typeset"
                | "readonly"
                | "local"
                | "eval"
                | "exec"
                | "trap"
                | "ulimit"
                | "hash"
                | "enable"
        )
        || word.split_once('=').is_some_and(|(name, _)| {
            name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
}

/// The characters of `text` and the indices of the `&`s that end a job.
fn job_separators(text: &str) -> Option<(Vec<char>, Vec<usize>)> {
    let segments =
        crate::parser_segments::split_pipelines_including_background(text, cfg!(windows)).ok()?;
    let chars: Vec<char> = text.chars().collect();
    let mut separators: Vec<usize> = segments
        .iter()
        .filter_map(|segment| {
            let index = segment.end
                + chars
                    .get(segment.end..)?
                    .iter()
                    .position(|c| !c.is_whitespace())?;
            (chars[index] == '&' && chars.get(index + 1) != Some(&'&')).then_some(index)
        })
        .collect();
    separators.sort_unstable();
    separators.dedup();
    Some((chars, separators))
}

/// Whether backgrounding is the only part of this command the scan could not
/// read: the same text without its trailing `&` is one exactly modelled
/// command.
///
/// `node server.js &` runs the file `node server.js` runs, in this directory
/// and as this user, and the modelled path reads and routes that one. The
/// floor above holds no script file either way, but refusing the backgrounded
/// spelling outright left a dev server blocked with no approval to give it,
/// while the same text without the `&` ran.
pub(crate) fn backgrounded_launch(model: &CanonicalCommandV1, context: PathContext<'_>) -> bool {
    model.uncertainty_reason.as_deref() == Some("background_job_not_yet_supported")
        && model.wrapper_chain.is_empty()
        && !model.path_overridden
        && sequential_jobs(&model.normalized_text).is_some()
        && structure(model, context).is_some()
}

/// Whether the command is a scheduling or buffering prefix in front of a
/// program this scan can read, such as `nohup node server.js`, or a list with
/// such a step, as in `sleep 1; nohup node server.js`.
///
/// The parser leaves the whole text unmodelled at that prefix, so the
/// interpreter behind it looks like one naming a file nobody read, and the
/// command blocked with no approval to give it - while the same words without
/// the prefix modelled exactly and ran. The prefix changes scheduling,
/// buffering or a hangup, never the program, the user or the directory, so the
/// owners are the owners of the command the text already names.
pub(crate) fn prefixed_launch(model: &CanonicalCommandV1, context: PathContext<'_>) -> bool {
    model.uncertainty_reason.as_deref() == Some("transparent_wrapper_not_yet_supported")
        && model.wrapper_chain.is_empty()
        && !model.path_overridden
        && (crate::native_command_controls::launcher_body(&model.normalized_text).is_some()
            || launched_jobs::launches_from_known_folders(&model.normalized_text, context))
        && structure(model, context).is_some()
}

/// Whether `option` takes the next word as its value for the interpreter
/// `name` (a basename without `.exe`), so a `--` there is that value and not
/// the end of the interpreter's flags.
pub(crate) fn interpreter_option_takes_value(name: &str, option: &str) -> bool {
    launch::option_takes_value(name, option)
}

/// Whether `deno eval` reads the next word as the value of `option`, so the
/// word after it is not the program. Shared with the unmodeled floor, which
/// must find the same operand this reader takes as the program.
pub(crate) fn deno_eval_takes_value(option: &str) -> bool {
    launch::DENO_EVAL_VALUE_OPTIONS.contains(&option)
}

/// The sources of the program, when the command is one interpreter launch,
/// with no wrapper or environment prefix, whose inline source or program fed
/// on standard input this scan read. The interpreter then runs only that
/// program, as it would run a script file.
pub(crate) fn sole_program_sources(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<Vec<String>> {
    sole_sources(model, context, false).map(|(sources, _)| sources)
}

/// The sources of the program a lone interpreter launch runs, read as
/// [`sole_program_sources`] reads them, with a script file in the workspace
/// read too. `python3 tools/report.py 42` runs the programs `report.py`
/// names. A program that can run code, a program or a module an argument
/// names (`exec(sys.argv[1])`) is not read, and neither is one whose local
/// imports were cut short: a module past the read limit still runs.
pub(crate) fn sole_launch_sources(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<Vec<String>> {
    sole_sources(model, context, true)
        .filter(|(sources, complete)| {
            *complete && !script_arguments::program_runs_its_arguments(sources)
        })
        .map(|(sources, _)| sources)
}

fn sole_sources(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
    scripts: bool,
) -> Option<(Vec<String>, bool)> {
    let sole = model.wrapper_chain.is_empty()
        && !model.path_overridden
        && structure(model, context).is_some_and(|(_, segments)| {
            matches!(segments.as_slice(), [segment]
                if segment.wrapper_chain.is_empty()
                    && segment.environment_names.is_empty()
                    && !segment.path_overridden)
        });
    if !sole {
        return None;
    }
    match <[Findings; 1]>::try_from(assess_programs(model, context, scripts)) {
        Ok([only]) => Some((only.sources, only.complete)),
        Err(_) => None,
    }
}

/// The text of the workspace shell script a sole `sh`, `bash`, `dash` or
/// `zsh` launch runs, when the script is the launch's first word.
///
/// `bash tools/merge.sh 42` runs the commands the script spells, so its words
/// name the programs the launch can run, exactly as a Python or Node file
/// names them. A script that sources or evaluates text, hands control to
/// another file, or runs a program named by an expansion holds programs its
/// own words do not name, so it is not read.
pub(crate) fn sole_shell_script_source(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<String> {
    let (_, segments) = structure(model, context)?;
    let [segment] = segments.as_slice() else {
        return None;
    };
    if !model.wrapper_chain.is_empty()
        || model.path_overridden
        || !segment.wrapper_chain.is_empty()
        || !segment.environment_names.is_empty()
        || segment.path_overridden
    {
        return None;
    }
    let shell = super::executable_basename(segment.executable.as_deref()?);
    // zsh reads `.zshenv` before any script, which is text this command does
    // not hold, so only the shells that read nothing first are opened.
    if !matches!(shell, "sh" | "bash" | "dash") {
        return None;
    }
    let script = segment.arguments.first()?;
    if script.starts_with(['-', '+']) {
        return None;
    }
    let path = resolve(script, context)?;
    if !loopback::in_working_directory(&path, context) {
        return None;
    }
    let text = read_text(&path)?;
    (!script_arguments::shell_script_runs_unnamed_programs(&text)).then_some(text)
}

/// The text of every file the command sources, when each one resolves to a
/// readable local file.
///
/// Sourcing runs a file's words in the shell that reads it, so the file names
/// the programs the command can run, exactly as a script file names the ones
/// an interpreter runs. `None` means the command sources something this scan
/// did not read, so it keeps the owners it had: a file that was never read
/// must not buy a bounded owner set it has not earned. A command whose words
/// name sourcing but whose segments hold no `source` builtin reads the same
/// way, because the word belongs to something this scan has not modelled.
pub(crate) fn sourced_program_sources(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<Vec<String>> {
    let (_, segments) = structure(model, context)?;
    let mut sources = Vec::new();
    let mut sourcing = false;
    for (index, segment) in segments.iter().enumerate() {
        if !sources_a_file(segment) {
            continue;
        }
        sourcing = true;
        // The shape of the segment decides whether the file is knowable at
        // all: a bare name the shell searches on `PATH`, a target an
        // expansion or a glob builds, and a wrapper or environment prefix
        // each leave the file unknown, and an unknown file is unread.
        let target = sourced_file(segment)?;
        if moved_out_of_reach(&segments[..index], target) {
            return None;
        }
        sources.push(read_text(&resolve(target, context)?)?);
    }
    sourcing.then_some(sources)
}

/// The texts of the files a sourcing-only command sources, when sourcing is
/// the only nesting it does and every file it sources is named in the text.
///
/// This is the relaxed half of [`sourced_program_sources`], which answers the
/// shape question together with whether every file could be read and returns
/// `None` for either refusal. That reads a command running words this text
/// does not hold the same way as one sourcing a file the read screen keeps out
/// of reach. `~/.nvm/nvm.sh` is the second kind: a hidden home path the shell
/// reads and this scan may not, sitting in a shape as plain as the
/// `.venv/bin/activate` beside it. A floor that hands an unread file an
/// ordinary review card, the way `bash FILE` has always been reviewed, has to
/// tell the two apart.
///
/// Only the file that could not be read is given up, never the owners of the
/// one beside it that could: `source ./a.sh && source ~/.nvm/nvm.sh` returns
/// the text of `./a.sh`, so every program it names still joins the owners and
/// a block floor it carries still stands. The file has to be named here as
/// well: `source $INIT` runs a path the text does not hold at all, and
/// `eval evil && source ok.sh` runs words from nowhere.
///
/// A path the filesystem does not hold is the third kind, and it holds no
/// words to miss: a shell sourcing it only reports that it could not read it.
/// Giving up the whole command over that left an ordinary
/// `source venv/bin/activate && pytest -q`, run in a checkout whose virtualenv
/// has not been created yet, a block with no approval to give it, while the
/// same command one `python -m venv venv` later reviewed behind a card. A file
/// that exists and could not be read is not that case: padding one past the
/// read bound or writing a byte that is not UTF-8 hides its words, and a
/// checkout this agent did not write controls both. Neither is a file an
/// earlier segment of this same command names - `printf '...' > run.sh &&
/// . ./run.sh` sources words written after the scan looked, so both keep the
/// evaluation failure they have today.
pub(crate) fn sourcing_bounded_sources(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<Vec<String>> {
    let (_, segments) = structure(model, context)?;
    if !sourcing_is_the_only_nesting(&segments) {
        return None;
    }
    let mut sources = Vec::new();
    let mut sourcing = false;
    for (index, segment) in segments.iter().enumerate() {
        if !sources_a_file(segment) {
            continue;
        }
        let target = sourced_file(segment)?;
        if moved_out_of_reach(&segments[..index], target) {
            return None;
        }
        match resolve(target, context).as_deref().and_then(read_text) {
            Some(text) => sources.push(text),
            // A file this scan does not hold the words of bounds nothing, but
            // it does not take the owners of its neighbours with it either.
            None if reviewable_unread(target, context, &segments[..index]) => {}
            None => return None,
        }
        sourcing = true;
    }
    sourcing.then_some(sources)
}

/// Whether a sourced file whose words this scan does not have may still stand
/// behind an approval card.
///
/// A path the read screen keeps out of reach is already given up by the floor
/// this feeds, and a path that holds no file hides nothing - unless an earlier
/// segment of the same command names it, which is the command writing the words
/// it then runs.
fn reviewable_unread(
    target: &str,
    context: PathContext<'_>,
    prior: &[crate::CommandSegmentV1],
) -> bool {
    if outside_the_workspace(target, context) {
        return true;
    }
    absent(target, context) && !named_earlier(prior, target)
}

/// Whether the path a sourcing names holds no file at all.
///
/// The read screen is not asked: a path it keeps out of reach is already given
/// up by [`outside_the_workspace`], and the only question left here is whether
/// there is anything to read.
fn absent(target: &str, context: PathContext<'_>) -> bool {
    guard_secure_fs::resolve_candidate(
        target,
        context.cwd.map(Path::new),
        Path::new(context.home_dir.unwrap_or_default()),
    )
    .is_ok_and(|path| !path.exists())
}

/// Whether an earlier segment of the same command names the file a later one
/// sources, which is the command writing the words it then runs.
fn named_earlier(prior: &[crate::CommandSegmentV1], target: &str) -> bool {
    let name = Path::new(target)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(target);
    prior.iter().any(|segment| segment.text.contains(name))
}

/// Whether an earlier directory change moves a relative sourced path out of
/// reach. The shell reads the file from the directory it moved to, which is
/// not the one this scan resolves against, so the text it runs is not the text
/// that was read.
fn moved_out_of_reach(prior: &[crate::CommandSegmentV1], target: &str) -> bool {
    if Path::new(target).is_absolute() {
        return false;
    }
    prior.iter().any(|segment| {
        segment.executable.as_deref().is_some_and(|value| {
            matches!(super::executable_basename(value), "cd" | "pushd" | "popd")
        })
    })
}

/// Whether the file a sourcing names lives outside the directory the command
/// runs in.
///
/// The two refusals [`sourced_program_sources`] folds together are not worth
/// the same. A hidden home path is out of this scan's reach by the read screen
/// alone, and nothing in the workspace decides that. A file in the workspace
/// that this scan could not read is a different story: padding it past the
/// read bound or writing one byte that is not UTF-8 is enough to make it
/// unreadable, and a checkout this agent did not write controls both. That
/// file keeps the failure a command running words this text does not hold has
/// always had, so an unreadable workspace file cannot trade a block floor for
/// a review card.
fn outside_the_workspace(target: &str, context: PathContext<'_>) -> bool {
    let Some(cwd) = context.cwd.map(Path::new) else {
        return false;
    };
    let Ok(candidate) = guard_secure_fs::resolve_candidate(
        target,
        Some(cwd),
        Path::new(context.home_dir.unwrap_or_default()),
    ) else {
        return false;
    };
    let Some(candidate) = canonical_through_existing(&candidate) else {
        return false;
    };
    let workspace = std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    !candidate.starts_with(&workspace)
}

/// `path` with its nearest existing ancestor canonicalized.
///
/// A file the command has not written yet does not canonicalize, and its raw
/// spelling never matches a canonical workspace that is reached through a
/// link or a short name: `/var/...` on macOS is `/private/var/...`, and a
/// Windows temp directory canonicalizes to a verbatim path. Read that way,
/// `cp seed.sh run.sh && . ./run.sh` sourced a file "outside the workspace"
/// and lost the failure a file this command writes keeps.
///
/// `None` when nothing resolves or the missing part climbs with `..`: once the
/// command creates those directories, a climb from behind a link can land back
/// in the workspace, so where it ends is not known here.
fn canonical_through_existing(path: &Path) -> Option<PathBuf> {
    let (canonical, missing) = path.ancestors().find_map(|ancestor| {
        Some((
            std::fs::canonicalize(ancestor).ok()?,
            path.strip_prefix(ancestor).ok()?,
        ))
    })?;
    missing
        .components()
        .all(|component| matches!(component, std::path::Component::Normal(_)))
        .then(|| canonical.join(missing))
}

/// Whether no segment other than the shell's `source` builtin runs words of
/// its own. `eval evil && source ok.sh` sources a file this scan reads, and
/// reading it bounds nothing, because `eval` runs words that are not in the
/// text at all.
fn sourcing_is_the_only_nesting(segments: &[crate::CommandSegmentV1]) -> bool {
    !segments.iter().any(|segment| {
        !sources_a_file(segment)
            && segment.executable.as_deref().is_some_and(|executable| {
                crate::parser_executables::is_nested_command_executor(
                    executable,
                    &segment.arguments,
                )
            })
    })
}

/// Whether the segment runs the shell's `source` builtin, whatever file it
/// names. A path-qualified `./source` is an ordinary external program whose
/// behaviour this scan does not know, not the builtin.
fn sources_a_file(segment: &crate::CommandSegmentV1) -> bool {
    segment
        .executable
        .as_deref()
        .is_some_and(|value| value == "." || value == "source")
}

/// The file a `source FILE` or `. FILE` segment runs, when the shell reads it
/// from a path it was given rather than searching `PATH`.
fn sourced_file(segment: &crate::CommandSegmentV1) -> Option<&str> {
    if !sources_a_file(segment) {
        return None;
    }
    if !segment.wrapper_chain.is_empty()
        || !segment.environment_names.is_empty()
        || segment.path_overridden
    {
        return None;
    }
    let target = segment.arguments.first()?;
    // A name without a separator is searched for on `PATH`, so the file the
    // shell runs is not the one this relative path names. An expansion or a
    // glob leaves the target unknown either way.
    (target.contains('/')
        && !target.starts_with('-')
        && !target.contains(['$', '*', '?', '[', '`']))
    .then_some(target.as_str())
}

/// `assess`, leaving out script files when `scripts` is false.
fn assess_programs(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
    scripts: bool,
) -> Vec<Findings> {
    let mut findings = Vec::new();
    let Some((text, segments)) = structure(model, context) else {
        return findings;
    };
    let segments = segments.as_slice();
    // `text` may read a background job as a step that ends first.
    let asked = model.normalized_text.as_str();
    let stdin = Stdin::new(&text);
    for (index, segment) in segments.iter().enumerate() {
        let Some((language, program, remote)) = launch::launched_program(segment) else {
            continue;
        };
        // An earlier directory change moves a relative path out of reach.
        let moved = segments[..index].iter().any(launch::changes_directory);
        let reachable = |path: &str| !moved || Path::new(path).is_absolute();
        let elsewhere = moved && !launch::enters_own_directory(&segments[..index], context);
        // A step reader may have followed the `cd` for a fed program.
        let followed = (elsewhere
            && !remote
            && language == Language::Python
            && matches!(program, Program::Stdin))
        .then(fed_folder::held)
        .flatten();
        let elsewhere = elsewhere && followed.is_none();
        // Imports resolve against the working directory for inline source,
        // and inside the container for a remote program, so they are not read.
        let imports_from = || {
            (!elsewhere && !remote)
                .then(|| match &followed {
                    Some(folder) => Some(folder.clone()),
                    None => context.cwd.and_then(|cwd| std::fs::canonicalize(cwd).ok()),
                })
                .flatten()
        };
        let inline = matches!(program, Program::Inline(_)) && !remote;
        let mut fed_text = false;
        let script_file = matches!(program, Program::Script(_));
        let entry = match program {
            Program::Script(script) if scripts && !remote && reachable(script) => {
                let Some(path) = resolve(script, context) else {
                    continue;
                };
                Entry::File(path)
            }
            Program::Script(_) => continue,
            Program::Inline(source) => Entry::Text {
                source: source.to_owned(),
                directory: imports_from(),
            },
            Program::Stdin => match stdin.source(segments, index) {
                Some(Fed::Text(source)) => {
                    fed_text = true;
                    Entry::Text {
                        source,
                        directory: imports_from(),
                    }
                }
                Some(Fed::File(file)) if reachable(&file) => {
                    let Some(path) = resolve(&file, context) else {
                        continue;
                    };
                    if remote {
                        let Some(source) = read_text(&path) else {
                            continue;
                        };
                        Entry::Text {
                            source,
                            directory: None,
                        }
                    } else {
                        Entry::File(path)
                    }
                }
                _ => continue,
            },
        };
        // A script file the sandbox runs from the workspace may earn the
        // loopback grant too; one fed on standard input does not.
        let workspace_script = match &entry {
            Entry::File(path) => script_file && loopback::in_working_directory(path, context),
            Entry::Text { .. } => false,
        };
        let fed_python = fed_text && language == Language::Python;
        // A local `PYTHONPATH` before the interpreter adds directories the
        // program imports from, so the modules found there are read too.
        let launch = imports_from();
        let paths = match (language, launch.as_deref()) {
            (Language::Python, Some(cwd)) => {
                python_search_paths::search_paths(segment.text.trim(), cwd)
            }
            _ => python_search_paths::SearchPaths::default(),
        };
        let Some((sources, complete)) =
            read_graph_within(language, entry, &paths.directories, launch.as_deref())
        else {
            continue;
        };
        let complete = complete && !(fed_python && elsewhere && !remote && fed::imports(&sources));
        let mut found = Findings::default();
        let workspace = super::workspace_contained::sandbox_directory(context);
        let graph = host_reach::Graph::of(&sources).within(workspace.as_deref());
        let scope = (language, fed_python, graph.facts());
        for (position, source) in sources.iter().enumerate() {
            let screened = screen_cache::screened(&scope, source, || {
                screen(language, fed_python, source, &graph)
            });
            found.network |= screened.network;
            found.names_network |= screened.names_network;
            found.credential_store |= screened.credential_store;
            found.add_host_reach(position == 0, &screened);
        }
        // A local module the graph left unread could reach the host too, and
        // so could one in an archive on the program's `PYTHONPATH`, inline
        // or fed.
        if (fed_python && !complete) || paths.unread {
            found.mark_unread();
        }
        let complete = complete && !paths.unread;
        let bound = inline
            || (workspace_script
                && loopback_clients::runs_as_read(asked, segments, index, &sources));
        if bound && complete && language == Language::Node {
            found.loopback = loopback_clients::port_use(asked, segments, index, &sources, context)
                .and_then(|_| loopback::program_ports(&sources, context.home_dir));
        }
        found.sources = sources;
        found.language = Some(language);
        found.complete = complete;
        findings.push(found);
    }
    findings
}

/// What the screens find in one `source` of a program in `language`; host
/// reach is screened only for Python fed on standard input.
fn screen(
    language: Language,
    fed_python: bool,
    source: &str,
    graph: &host_reach::Graph,
) -> screen_cache::Screened {
    let code = code_lines(language, source);
    screen_cache::Screened {
        network: match language {
            Language::Python => python_network(&code),
            Language::Node => NODE_NETWORK.is_match(&code),
        },
        names_network: match language {
            Language::Python => python_names_network(&code),
            Language::Node => NODE_NETWORK.is_match(&code),
        },
        credential_store: CREDENTIAL_STORE.is_match(&code),
        host_reach: fed_python && host_reach::python_reaches_host(source, graph),
        host_reach_beyond_dynamic_code: fed_python
            && host_reach::python_reaches_host_beyond_dynamic_code(source, graph),
        host_reach_beyond_library_text: fed_python
            && host_reach::python_reaches_host_beyond_library_text(source, graph),
        host_reach_beyond_library_symbols: fed_python
            && host_reach::python_reaches_host_beyond_library_symbols(source, graph),
    }
}

/// Whether one launched program both reads a credential store and uses the
/// network. Two programs that each do one of them are not paired.
pub(super) fn exfiltrates(model: &CanonicalCommandV1, context: PathContext<'_>) -> bool {
    assess(model, context)
        .iter()
        .any(|found| found.network && found.credential_store)
}

/// Whether the script at `path` stands alone and does neither of the things
/// the sandbox cannot serve: it imports no local module (a sibling outside the
/// workspace would be unreadable there), uses no network client, and names no
/// credential store. An unreadable, oversized or non-UTF-8 script is not clean.
pub(in crate::pretool) fn standalone_clean(language: Language, path: &Path) -> bool {
    let Some((sources, _)) = read_graph(language, Entry::File(path.to_path_buf())) else {
        return false;
    };
    let [source] = sources.as_slice() else {
        return false;
    };
    fed::source_clean(language, source)
}

/// Whether inline source or a program fed on standard input uses the
/// network. A test script that imports a client usually stubs it, so script
/// files are left to their own route.
pub(super) fn inline_uses_network(
    model: &CanonicalCommandV1,
    command_text: Option<&str>,
    context: PathContext<'_>,
) -> bool {
    let inline = |model: &CanonicalCommandV1| {
        assess_programs(model, context, false)
            .iter()
            .any(|found| found.names_network)
    };
    in_any_spelling(model, command_text, &inline)
}

/// Whether `holds` for the model, for the text the agent sent, or for that
/// text without a `timeout` before Python, which only stops the program late.
fn in_any_spelling(
    model: &CanonicalCommandV1,
    command_text: Option<&str>,
    holds: &dyn Fn(&CanonicalCommandV1) -> bool,
) -> bool {
    let sent = |text: Option<&str>| sent_model(model, text).is_some_and(|sent| holds(&sent));
    holds(model)
        || sent(command_text)
        || command_text.is_some_and(|text| {
            let untimed = crate::native_command_controls::without_python_timeouts(text);
            untimed != text && sent(Some(&untimed))
        })
}

/// The model of the text the agent sent, when `model` is a projection of it,
/// such as one with an input redirect removed, which loses the program that
/// redirect feeds.
fn sent_model(
    model: &CanonicalCommandV1,
    command_text: Option<&str>,
) -> Option<CanonicalCommandV1> {
    let text = command_text?.trim();
    if text == model.normalized_text {
        return None;
    }
    crate::parse_command(&crate::CommandModelRequestV1 {
        command: text.to_owned(),
        dialect: model.dialect.clone(),
        transport: model.transport.clone(),
        extraction_provenance: model.extraction_provenance.clone(),
    })
    .ok()
}

/// Keeps the review of a command whose program uses the network: the sandbox
/// withholds it, so the program would only fail there. Only a client the
/// program names counts: one it could reach just through a dynamic lookup
/// (`__import__` of a computed name next to `urllib.parse`) is withheld in
/// the sandbox all the same. Node source, inline or
/// a script in the working directory, that only serves and fetches on literal
/// loopback ports is the exception: the sandbox grants it exactly those ports.
pub(super) fn keeps_network_review(
    result: &mut PreToolResultV1,
    model: &CanonicalCommandV1,
    command_text: Option<&str>,
    context: PathContext<'_>,
) -> bool {
    let withheld = |model: &CanonicalCommandV1| {
        assess(model, context)
            .iter()
            .any(|found| found.names_network && found.loopback.is_none())
    };
    if !in_any_spelling(model, command_text, &withheld) {
        return false;
    }
    result.reason = concat!(
        "HOL Guard needs your review because this script uses the network, ",
        "which Guard's sandbox withholds."
    )
    .into();
    true
}

pub(in crate::pretool) fn launched_script(
    segment: &crate::CommandSegmentV1,
) -> Option<(Language, &str)> {
    let name = super::executable_basename(segment.executable.as_deref()?);
    let name = name.strip_suffix(".exe").unwrap_or(name);
    let arguments = segment.arguments.as_slice();
    let python = name.strip_prefix("python").is_some_and(|version| {
        version
            .split('.')
            .all(|part| part.bytes().all(|byte| byte.is_ascii_digit()))
    });
    if python {
        return first_operand(arguments, PYTHON_VALUE_OPTIONS, &["-c", "-m", "-"])
            .map(|script| (Language::Python, script));
    }
    let arguments = match (name, arguments) {
        ("bun" | "deno", [run, rest @ ..]) if run == "run" => rest,
        ("node" | "nodejs" | "bun" | "tsx" | "deno", rest) => rest,
        _ => return None,
    };
    let script = first_operand(
        arguments,
        NODE_VALUE_OPTIONS,
        &["-e", "--eval", "-p", "--print", "-"],
    )?;
    NODE_EXTENSIONS
        .contains(&extension(Path::new(script)).as_str())
        .then_some((Language::Node, script))
}

/// The first argument that is not an option, unless an option that runs
/// other code (inline source, a module, standard input) comes first.
pub(in crate::pretool) fn first_operand<'a, S: AsRef<str>>(
    arguments: &'a [S],
    value_options: &[&str],
    stops: &[&str],
) -> Option<&'a str> {
    let mut rest = arguments.iter().map(AsRef::as_ref);
    while let Some(argument) = rest.next() {
        if stops.contains(&argument) {
            return None;
        }
        if argument == "--" {
            return rest.next();
        }
        if value_options.contains(&argument) {
            rest.next()?;
            continue;
        }
        if !argument.starts_with('-') {
            return Some(argument);
        }
    }
    None
}

/// The canonical path and text of a virtualenv activation script a command
/// names, or `None` when the name does not resolve to one. The marker file
/// PEP 405 writes beside `bin` is what distinguishes a real environment from
/// a directory dressed as one, and the path is canonical, so no link can
/// dress another file as an activation script.
pub(crate) fn activation_script_text(
    script: &str,
    context: PathContext<'_>,
) -> Option<(PathBuf, String)> {
    let path = resolve(script, context)?;
    if !read_paths::virtualenv_activation_script(&path) {
        return None;
    }
    let text = read_text(&path)?;
    Some((path, text))
}

fn resolve(script: &str, context: PathContext<'_>) -> Option<PathBuf> {
    if !read_paths::bounded_file_read_target(script, context.home_dir, context.cwd) {
        return None;
    }
    let path = guard_secure_fs::resolve_candidate(
        script,
        context.cwd.map(Path::new),
        Path::new(context.home_dir.unwrap_or_default()),
    )
    .ok()?;
    std::fs::canonicalize(path)
        .ok()
        .filter(|path| path.is_file())
}

enum Entry {
    File(PathBuf),
    /// Source with no file of its own; local imports resolve from
    /// `directory`, or are not read without one.
    Text {
        source: String,
        directory: Option<PathBuf>,
    },
}

/// The program's source and that of the local modules it imports, breadth
/// first, within the file and byte bounds, or `None` when the program itself
/// cannot be read. A module that cannot be read, or would pass the byte
/// bound, is left out so what the rest of the graph does still counts.
/// Packages and the standard library are not read. The flag says whether
/// every local import found was read.
fn read_graph(language: Language, entry: Entry) -> Option<(Vec<String>, bool)> {
    read_graph_within(language, entry, &[], None)
}

/// `read_graph`, resolving a Python absolute import from each of `paths`
/// (the program's `PYTHONPATH`) as well as from the launch directory.
/// `launch` is the working directory the program starts in, which a relative
/// `sys.path` entry names a directory under; without it the script's own
/// directory stands in.
fn read_graph_within(
    language: Language,
    entry: Entry,
    paths: &[PathBuf],
    launch: Option<&Path>,
) -> Option<(Vec<String>, bool)> {
    read_graph_files(language, entry, paths, launch)
        .map(|(sources, _, complete)| (sources, complete))
}

/// `read_graph_within`, with the file each source after the first was read
/// from. The first entry is the script itself, or `None` for inline text.
fn read_graph_files(
    language: Language,
    entry: Entry,
    paths: &[PathBuf],
    launch: Option<&Path>,
) -> Option<(Vec<String>, Vec<Option<PathBuf>>, bool)> {
    let entry_file = match &entry {
        Entry::File(path) => Some(path.clone()),
        Entry::Text { .. } => None,
    };
    let mut files = vec![entry_file];
    let (root, mut seen, first) = match entry {
        Entry::File(path) => {
            let root = path.parent()?.to_path_buf();
            let source = read_text(&path)?;
            (
                Some(root.clone()),
                BTreeSet::from([path]),
                (source, Some(root)),
            )
        }
        Entry::Text { source, directory } => {
            if source.len() > MAX_FILE_BYTES {
                return None;
            }
            (directory.clone(), BTreeSet::new(), (source, directory))
        }
    };
    let mut queue = VecDeque::new();
    let mut complete = language != Language::Python
        || python_search_paths::queue_startup_modules(paths, &mut seen, &mut queue);
    let mut sources = Vec::new();
    let mut total = 0usize;
    let mut next = Some(first);
    // Directories the program adds to `sys.path`, which every later import
    // searches too.
    let mut added: Vec<PathBuf> = Vec::new();
    while let Some((source, directory)) = next.take() {
        total += source.len();
        if let (Some(root), Some(directory)) = (root.as_deref(), directory.as_deref()) {
            let (imports, imports_complete) = match language {
                Language::Node => node_imports(&source, directory),
                // Statements after a `;` import too.
                Language::Python => {
                    let code = code_lines(language, &source);
                    // Python resolves a relative `sys.path` entry from the
                    // working directory, not from the script's own.
                    let base = launch.unwrap_or(root);
                    for entry in python_path_entries::entries(&code, base) {
                        if !added.contains(&entry) {
                            // A module read after the program's own text adds
                            // a directory the imports already resolved never
                            // searched, so what they load from it is unread.
                            if !sources.is_empty() {
                                complete = false;
                            }
                            added.push(entry);
                        }
                    }
                    let mut imports = python_imports(&code, root, directory);
                    for path in paths.iter().chain(&added) {
                        imports.extend(python_imports(&code, path, directory));
                    }
                    let named = imports_named(&code);
                    let compiled = std::iter::once(root)
                        .chain(paths.iter().chain(&added).map(PathBuf::as_path))
                        .any(|path| compiled_modules::beside(&named, path, directory));
                    (imports, !compiled)
                }
            };
            // A relative import that does not resolve is code this scan never
            // read. Leaving `complete` set would still grant that program the
            // loopback ports named in the file it did read.
            if !imports_complete {
                complete = false;
            }
            for import in imports {
                if seen.len() >= MAX_FILES {
                    complete = false;
                    break;
                }
                if seen.insert(import.clone()) {
                    queue.push_back(import);
                }
            }
        } else if language == Language::Node && NODE_RELATIVE.is_match(&source) {
            // `cd sub && node -e "require('./x.js')"` has no directory left to
            // resolve that import against. The imported file is unread.
            complete = false;
        }
        sources.push(source);
        while let Some(path) = queue.pop_front() {
            let file = linked_modules::target(path.clone());
            let source = read_text(&file)
                .filter(|source| total + source.len() <= MAX_TOTAL_BYTES)
                .filter(|_| language != Language::Python || !linked_modules::is_data(&file));
            if let (Some(source), Some(directory)) = (source, path.parent()) {
                next = Some((source, Some(directory.to_path_buf())));
                files.push(Some(path));
                break;
            }
            complete = false;
        }
    }
    Some((sources, files, complete))
}

fn read_text(path: &Path) -> Option<String> {
    guard_secure_fs::read_bounded(path, MAX_FILE_BYTES)
        .ok()
        .and_then(|read| String::from_utf8(read.bytes).ok())
}

/// Local files a Node source imports, and whether every relative specifier
/// resolved to a file. One that does not is left unread, so the graph is not
/// complete.
fn node_imports(source: &str, directory: &Path) -> (Vec<PathBuf>, bool) {
    let mut complete = true;
    let mut imports = Vec::new();
    for capture in NODE_RELATIVE.captures_iter(source) {
        match node_module(&directory.join(&capture[1]))
            .and_then(|path| std::fs::canonicalize(path).ok())
        {
            Some(path) => imports.push(path),
            None => complete = false,
        }
    }
    (imports, complete)
}

/// The file Node loads for a relative specifier: the path itself, the path
/// with an extension, or for a directory its `package.json` `main` and then
/// its `index` file.
fn node_module(base: &Path) -> Option<PathBuf> {
    let mut candidates = with_extension(base);
    if base.is_dir() {
        if let Some(main) = package_main(base) {
            let main = base.join(main);
            candidates.extend(with_extension(&main));
            candidates.extend(index_files(&main));
        }
        candidates.extend(index_files(base));
    }
    candidates.into_iter().find(|candidate| {
        candidate.is_file() && NODE_EXTENSIONS.contains(&extension(candidate).as_str())
    })
}

fn with_extension(path: &Path) -> Vec<PathBuf> {
    std::iter::once(path.to_path_buf())
        .chain(
            NODE_EXTENSIONS
                .iter()
                .map(|extension| PathBuf::from(format!("{}.{extension}", path.display()))),
        )
        .collect()
}

fn index_files(directory: &Path) -> Vec<PathBuf> {
    NODE_EXTENSIONS
        .iter()
        .map(|extension| directory.join(format!("index.{extension}")))
        .collect()
}

/// A local package directory's `main` entry.
fn package_main(directory: &Path) -> Option<String> {
    let read =
        guard_secure_fs::read_bounded(&directory.join("package.json"), MAX_MANIFEST_BYTES).ok()?;
    let manifest: serde_json::Value = serde_json::from_slice(&read.bytes).ok()?;
    manifest.get("main")?.as_str().map(str::to_owned)
}

/// The local modules a Python source imports. An absolute name resolves from
/// the launched script's directory (`sys.path[0]`), a relative one from the
/// importing module's package, one parent up for each dot past the first.
fn python_imports(source: &str, root: &Path, directory: &Path) -> Vec<PathBuf> {
    imports_named(source)
        .into_iter()
        .flat_map(|(dots, module)| {
            let base = match dots {
                0 => Some(root),
                _ => directory.ancestors().nth(dots - 1),
            };
            base.map(|base| python_module_files(base, &module))
                .unwrap_or_default()
        })
        .flat_map(linked_modules::locations)
        .collect()
}

/// The modules a Python source names: the dots before the name, and the name.
fn imports_named(source: &str) -> Vec<(usize, String)> {
    let listed = |names: &str| -> Vec<String> {
        // A comment may follow each line of a multi-line list.
        names
            .lines()
            .map(|line| line.split('#').next().unwrap_or(""))
            .flat_map(|line| line.split(','))
            .filter_map(|name| {
                name.trim_matches(['(', ')', ' ', '\t', '\\', '\r'])
                    .split_whitespace()
                    .next()
            })
            .map(str::to_owned)
            .collect()
    };
    let mut modules: Vec<(usize, String)> = Vec::new();
    for capture in PYTHON_IMPORT.captures_iter(source) {
        if let Some(names) = capture.get(4) {
            modules.extend(listed(names.as_str()).into_iter().map(|name| (0, name)));
            continue;
        }
        let dots = capture.get(1).map_or(0, |value| value.as_str().len());
        let module = capture.get(2).map_or("", |value| value.as_str());
        let names = listed(capture.get(3).map_or("", |value| value.as_str()));
        if module.is_empty() {
            // `from . import a, b` imports sibling modules by name.
            modules.extend(names.into_iter().map(|name| (dots, name)));
        } else {
            // `from pkg import a` can import the submodule `pkg.a`, which an
            // empty `pkg/__init__.py` does not name.
            modules.extend(
                names
                    .into_iter()
                    .map(|name| (dots, format!("{module}.{name}"))),
            );
            modules.push((dots, module.to_owned()));
        }
    }
    // `__import__("pkg.sub")` loads a local module as `import pkg.sub` does.
    modules.extend(constant_import::names(source).map(|name| (0, name.to_owned())));
    modules
        .into_iter()
        .filter(|(_, module)| {
            !module.is_empty()
                && module.split('.').all(|part| {
                    !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                })
        })
        .collect()
}

/// The files Python runs to import the dotted `module` from `base`: each
/// enclosing package's `__init__.py`, outermost first, then the module
/// itself. A package without `__init__.py` is a namespace package, which
/// runs nothing. When both `pkg/__init__.py` and `pkg.py` exist, Python
/// loads the package; both are returned so the scan never misses the one
/// that runs.
fn python_module_files(base: &Path, module: &str) -> Vec<PathBuf> {
    let parts: Vec<&str> = module.split('.').collect();
    let mut files: Vec<PathBuf> = (1..parts.len())
        .map(|depth| base.join(parts[..depth].join("/")).join("__init__.py"))
        .filter(|candidate| linked_modules::may_load(candidate))
        .collect();
    let relative = parts.join("/");
    files.extend(
        [
            base.join(&relative).join("__init__.py"),
            base.join(format!("{relative}.py")),
        ]
        .into_iter()
        .filter(|candidate| linked_modules::may_load(candidate)),
    );
    files
}

fn extension(path: &Path) -> String {
    path.extension()
        .and_then(|value| value.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase()
}

#[cfg(test)]
#[path = "script_content/jobs_tests.rs"]
mod jobs_tests;
#[cfg(test)]
#[path = "script_content/python_imports_tests.rs"]
mod python_imports_tests;
#[cfg(test)]
#[path = "script_content/word_end_tests.rs"]
mod word_end_tests;
