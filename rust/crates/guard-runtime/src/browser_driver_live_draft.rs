//! `browser-driver draft`: a browser driver profile drafted from a running server's own tool list
//! (BPN-T094), behind `hol-guard extensions generate --browser --from-tools`.
//!
//! The command starts the MCP server the contributor names, asks it for its tools and stops it. Each
//! tool then gets a proposed action from its name, and the contributor keeps or changes every one.
//! Nothing is written until the last answer is in: input that ends early leaves no file. The draft
//! itself comes from [`crate::browser_driver_builder_command`], so it is as strict as one made from a
//! saved tool list.

use std::fs::OpenOptions;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex, PoisonError,
};

use serde_json::{json, Map, Value};

use guard_command::local_mcp_stdio::{resolve_launch_argv, run_mcp_stdio_probe};

use crate::browser_driver_builder_command::run_command;
use crate::browser_driver_other_reason::has_risky_word;

pub(crate) const DRAFT: &str = "draft";

/// A first `npx` start downloads the package, so this is longer than Guard's own probes.
const LIST_SECONDS: f64 = 90.0;
const REASON_MAX_CHARS: usize = 280;

/// Every action a profile can name, in the order `?` prints them.
const VERBS: &[&str] = &[
    "Navigate",
    "Read",
    "Click",
    "Type",
    "Key",
    "Select",
    "Scroll",
    "Screenshot",
    "Upload",
    "Download",
    "Evaluate",
    "CookieRead",
    "CookieWrite",
    "StorageRead",
    "StorageWrite",
    "Intercept",
    "Permission",
    "TabControl",
    "Attach",
    "ExtensionManage",
    "ProfileManage",
    "AuthenticatorManage",
    "AppInstall",
    "Record",
    "Emulate",
    "Delegate",
    "DelegateRead",
    "Other",
];

#[derive(Debug, PartialEq)]
struct Failure(String, String);

fn failure(code: &str, message: &str) -> Failure {
    Failure(code.to_owned(), message.to_owned())
}

#[derive(Debug, Default)]
struct Options {
    command: String,
    output: PathBuf,
    gate_output: Option<PathBuf>,
    /// `slug`, `server`, `name`, `publisher` and `package`, as the drafter reads them.
    request: Map<String, Value>,
    as_json: bool,
}

/// Run `browser-driver draft` with the arguments after it; the process exit code.
pub(crate) fn run(argv: &[String]) -> i32 {
    let as_json = argv.iter().any(|word| word == "--json");
    let result = parse(argv).and_then(|options| {
        let mut answers = std::io::stdin().lock();
        draft(&options, live_tools, &mut answers, &mut std::io::stderr())
    });
    match result {
        Ok(reply) if as_json => println!("{reply}"),
        Ok(reply) => println!(
            "Drafted a browser driver profile with {} tools and its benign gate rows.\nSet profileMode \
             once you know how the driver starts its browser, then run extensions validate --browser \
             --gate-rows.",
            reply["tools"]
        ),
        Err(Failure(code, message)) if as_json => {
            println!("{}", json!({"error": {"code": code, "message": message}}));
            return 2;
        }
        Err(Failure(code, message)) => {
            eprintln!("{code}: {message}");
            return 2;
        }
    }
    0
}

fn parse(argv: &[String]) -> Result<Options, Failure> {
    let mut options = Options::default();
    let mut words = argv.iter();
    while let Some(word) = words.next() {
        if word == "--json" {
            options.as_json = true;
            continue;
        }
        // A value that starts with `--` is a forgotten value, not a value.
        let value = words
            .next()
            .filter(|value| !value.trim().is_empty() && !value.starts_with("--"))
            .ok_or_else(|| failure("invalid_request", "An option is missing its value."))?;
        match word.as_str() {
            "--command" => options.command = value.clone(),
            "--output" => options.output = PathBuf::from(value),
            "--gate-output" => options.gate_output = Some(PathBuf::from(value)),
            "--slug" | "--server" | "--name" | "--publisher" | "--package" => {
                options.request.insert(word[2..].to_owned(), json!(value));
            }
            _ => return Err(failure("invalid_request", "An option is not supported.")),
        }
    }
    if options.command.is_empty() || options.output.as_os_str().is_empty() {
        return Err(failure(
            "invalid_request",
            "Provide the server's start command and --output.",
        ));
    }
    Ok(options)
}

/// The tools the server lists, from one bounded start. The server gets Guard's plain probe
/// environment, so no credential of this shell reaches it.
fn live_tools(command: &str) -> Result<Vec<Value>, Failure> {
    let cwd = std::env::current_dir()
        .map_err(|_| failure("tools_unavailable", "The current folder cannot be read."))?;
    let argv = resolve_launch_argv(command, &cwd).ok_or_else(|| {
        failure(
            "launch_unsupported",
            "Give --from-tools one plain start command, such as \"npx -y some-browser-mcp\", with no pipes or redirects.",
        )
    })?;
    let stop = Arc::new(AtomicBool::new(false));
    let listing = Arc::new(Mutex::new(true));
    stop_on_signal(&stop, &listing);
    let catalog = run_mcp_stdio_probe(&argv, LIST_SECONDS, None, None, None, &stop);
    if !finish_listing(&stop, &listing) {
        return Err(failure("tools_unavailable", "The draft was stopped."));
    }
    if !catalog.complete {
        // A partial list would draft a profile that silently misses tools.
        let reason = catalog.reason.unwrap_or_else(|| "incomplete".to_owned());
        return Err(Failure(
            "tools_unavailable".to_owned(),
            format!("The server did not give its full tool list ({reason})."),
        ));
    }
    Ok(catalog.tools)
}

/// Ends the listing, and says whether it ran to its end. The lock makes a stop signal either count
/// here or end the process, so none is lost between the two.
fn finish_listing(stop: &AtomicBool, listing: &Mutex<bool>) -> bool {
    let mut listing = listing.lock().unwrap_or_else(PoisonError::into_inner);
    *listing = false;
    !stop.load(Ordering::Acquire)
}

/// Whether a stop signal cancelled a running listing. If not, the caller ends the process.
#[cfg(unix)]
fn cancel_listing(stop: &AtomicBool, listing: &Mutex<bool>) -> bool {
    let listing = listing.lock().unwrap_or_else(PoisonError::into_inner);
    if *listing {
        stop.store(true, Ordering::Release);
    }
    *listing
}

/// The server runs in a process group of its own, so Ctrl-C reaches this process but not the server.
/// While the server is listing, a stop signal cancels the probe, which then stops the server and
/// everything it started. Afterwards the signal ends this process as usual.
#[cfg(unix)]
fn stop_on_signal(stop: &Arc<AtomicBool>, listing: &Arc<Mutex<bool>>) {
    use nix::sys::signal::{SigSet, Signal};

    let mut signals = SigSet::empty();
    for signal in [Signal::SIGINT, Signal::SIGTERM, Signal::SIGHUP] {
        signals.add(signal);
    }
    // Threads started from here inherit the mask, so only the waiting thread sees these signals.
    if signals.thread_block().is_err() {
        return;
    }
    let (stop, listing) = (Arc::clone(stop), Arc::clone(listing));
    std::thread::spawn(move || {
        while let Ok(signal) = signals.wait() {
            if !cancel_listing(&stop, &listing) {
                std::process::exit(128 + signal as i32);
            }
        }
    });
}

/// On Windows the server is in a job object that closes with this process.
#[cfg(not(unix))]
fn stop_on_signal(_stop: &Arc<AtomicBool>, _listing: &Arc<Mutex<bool>>) {}

fn draft(
    options: &Options,
    list: impl Fn(&str) -> Result<Vec<Value>, Failure>,
    answers: &mut impl BufRead,
    prompts: &mut impl Write,
) -> Result<Value, Failure> {
    let rows_path = options
        .gate_output
        .clone()
        .unwrap_or_else(|| gate_rows_path(&options.output));
    if rows_path == options.output {
        return Err(failure(
            "output_exists",
            "The gate rows need a file of their own; choose another --gate-output.",
        ));
    }
    // Checked before the server starts, so a long list of answers is not lost to a taken name.
    for path in [&options.output, &rows_path] {
        if path.symlink_metadata().is_ok() {
            return Err(failure(
                "output_exists",
                "An output file already exists; choose a new --output or --gate-output.",
            ));
        }
    }
    let mut request = options.request.clone();
    request.insert("op".to_owned(), json!("generate"));
    // Missing flags are refused before the server starts, by the drafter's own checks.
    request.insert(
        "document".to_owned(),
        json!(json!([{"name": "probe"}]).to_string()),
    );
    generate(&request)?;

    let tools = list(&options.command)?;
    request.insert(
        "document".to_owned(),
        json!(Value::Array(tools).to_string()),
    );
    let proposed = generate(&request)?;
    let skipped = count_skipped(&proposed["notes"]);
    if skipped > 0 {
        say(
            prompts,
            &format!("{skipped} listed tools have names or a count a profile cannot hold and are left out.\n"),
        )?;
    }
    let confirmed = confirm(&proposed["proposals"], answers, prompts)?;
    request.insert("confirmed".to_owned(), Value::Object(confirmed));
    let reply = generate(&request)?;
    write_pair(options, &rows_path, &reply)?;
    Ok(json!({
        "generated": true,
        "browser": true,
        "driverId": reply["profile"]["id"],
        "tools": reply["profile"]["tools"].as_array().map_or(0, Vec::len),
        "output": options.output.display().to_string(),
        "gateRowsOutput": rows_path.display().to_string(),
        "gateRows": reply["gateRows"].as_array().map_or(0, Vec::len),
        "proposals": reply["proposals"],
        "notes": reply["notes"],
    }))
}

fn generate(request: &Map<String, Value>) -> Result<Value, Failure> {
    let reply = run_command(Value::Object(request.clone()).to_string().as_bytes());
    if reply["ok"] == json!(true) {
        return Ok(reply);
    }
    let part = |key: &str| reply["error"][key].as_str().unwrap_or("browser_generate");
    Err(failure(part("code"), part("message")))
}

fn count_skipped(notes: &Value) -> usize {
    let left_out = ["tool_skipped", "tool_name_unsupported", "tool_limit"];
    notes.as_array().map_or(0, |notes| {
        notes
            .iter()
            .filter(|note| {
                note["code"]
                    .as_str()
                    .is_some_and(|code| left_out.contains(&code))
            })
            .count()
    })
}

/// One question per tool. The answers, keyed by tool name.
fn confirm(
    proposals: &Value,
    answers: &mut impl BufRead,
    prompts: &mut impl Write,
) -> Result<Map<String, Value>, Failure> {
    let proposals = proposals.as_array().map(Vec::as_slice).unwrap_or_default();
    say(
        prompts,
        "Press Enter to keep the proposed action, type another one, or ? to list them.\n",
    )?;
    let mut confirmed = Map::new();
    for (index, proposal) in proposals.iter().enumerate() {
        let tool = proposal["tool"].as_str().unwrap_or_default();
        let verb = proposal["verb"].as_str().unwrap_or("Other");
        let from = match proposal["evidence"].as_str() {
            Some(word) => format!("from \"{word}\""),
            None => "the name does not say".to_owned(),
        };
        let place = format!("[{}/{}]", index + 1, proposals.len());
        let verb = loop {
            let answer = ask(
                answers,
                prompts,
                &format!("{place} {tool}: {verb} ({from}) > "),
            )?;
            if answer.is_empty() {
                break verb;
            }
            if let Some(known) = VERBS
                .iter()
                .find(|known| known.eq_ignore_ascii_case(&answer))
            {
                break known;
            }
            say(prompts, &format!("Actions: {}\n", VERBS.join(", ")))?;
        };
        let mut row = Map::from_iter([("verb".to_owned(), json!(verb))]);
        if verb == "Other" && has_risky_word(tool) {
            let reason = loop {
                let question = "      Its name suggests a risky action. Why does no action fit? > ";
                let answer = ask(answers, prompts, question)?;
                if !answer.is_empty() {
                    break answer;
                }
            };
            let reason: String = reason.chars().take(REASON_MAX_CHARS).collect();
            row.insert("otherReason".to_owned(), json!(reason));
        }
        confirmed.insert(tool.to_owned(), Value::Object(row));
    }
    Ok(confirmed)
}

fn ask(
    answers: &mut impl BufRead,
    prompts: &mut impl Write,
    question: &str,
) -> Result<String, Failure> {
    say(prompts, question)?;
    let mut line = String::new();
    match answers.read_line(&mut line) {
        Ok(read) if read > 0 => Ok(line.trim().to_owned()),
        _ => Err(failure(
            "not_confirmed",
            "The answers ended before every tool was confirmed. Nothing was written.",
        )),
    }
}

fn say(prompts: &mut impl Write, text: &str) -> Result<(), Failure> {
    prompts
        .write_all(text.as_bytes())
        .and_then(|()| prompts.flush())
        .map_err(|_| failure("not_confirmed", "The questions could not be shown."))
}

/// `<stem>.gate-rows.json` next to the profile, the same default `--input` drafts use.
fn gate_rows_path(output: &Path) -> PathBuf {
    let name = output.file_name().unwrap_or_default().to_string_lossy();
    let stem = name.strip_suffix(".json").unwrap_or(&name);
    output.with_file_name(format!("{stem}.gate-rows.json"))
}

/// Both files or neither.
fn write_pair(options: &Options, rows_path: &Path, reply: &Value) -> Result<(), Failure> {
    let refused = |_| failure("unsafe_path", "An output file could not be written.");
    let text = |key: &str| reply[key].as_str().unwrap_or_default();
    write_new(&options.output, text("profileText")).map_err(refused)?;
    write_new(rows_path, text("gateRowsText")).map_err(|error| {
        let _ = std::fs::remove_file(&options.output);
        refused(error)
    })
}

/// Creates the file and never replaces or follows an existing one. A half-written file is removed.
fn write_new(path: &Path, text: &str) -> std::io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(text.as_bytes()).inspect_err(|_| {
        let _ = std::fs::remove_file(path);
    })
}

#[cfg(test)]
#[path = "browser_driver_live_draft_tests.rs"]
mod tests;
