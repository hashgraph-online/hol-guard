//! The native sink for a call the resident routed to the workspace sandbox.
//!
//! A `PreToolUse` hook whose native answer is `workspace-contained-v1` is
//! rewritten to run this sink on a private snapshot of the call. The sink
//! reads and removes the snapshot, asks the live resident for the receipt
//! again, prepares the sandbox plan, asks once more so the plan and the launch
//! bind the same evidence, and runs the command under the host's sandbox:
//! Seatbelt on macOS, a bubblewrap overlay on Linux. It replaces
//! `guard execute-contained-test` for that shape, step for step: every check
//! that fails, fails closed with the reason that command printed, and nothing
//! runs outside the sandbox except the `git init` a plan bootstraps, the
//! Git steps that follow passing checks and a `git worktree add` that comes
//! before them, each once the resident proves it again.
//!
//! Rust owns every verdict: the resident's receipt, the operations' plan.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use crate::contained_test_request::RECEIPT_ONLY_FIELD;
use native_reply::envelope;

#[path = "contained_workspace_sink_causes.rs"]
mod causes;
#[path = "contained_workspace_sink_config_held.rs"]
mod config_held;
#[path = "contained_workspace_sink_daemon.rs"]
mod daemon;
#[path = "contained_workspace_sink_directory.rs"]
mod directory;
#[path = "contained_workspace_sink_egress.rs"]
mod egress;
#[path = "contained_workspace_sink_entry_check.rs"]
mod entry_check;
#[path = "contained_workspace_sink_envelope.rs"]
mod envelope;
#[path = "contained_esbuild_image.rs"]
mod esbuild_image;
#[path = "contained_workspace_sink_failure_record.rs"]
mod failure_record;
pub(crate) use failure_record::run;
#[path = "contained_workspace_sink_filters.rs"]
mod filters;
#[path = "contained_workspace_sink_folder_refusal.rs"]
mod folder_refusal;
#[cfg(not(target_os = "linux"))]
#[path = "contained_workspace_sink_git_watch.rs"]
mod git_watch;
#[path = "contained_workspace_sink_grant.rs"]
mod grant;
#[path = "contained_workspace_sink_journal.rs"]
mod journal;
#[path = "contained_workspace_sink_launcher.rs"]
pub(super) mod launcher;
#[path = "contained_workspace_sink_native_reply.rs"]
mod native_reply;
#[path = "contained_node_build_sink.rs"]
mod node_build;
#[path = "contained_workspace_sink_output.rs"]
mod output;
#[cfg(any(target_os = "linux", all(unix, test)))]
#[path = "contained_workspace_sink_overlay.rs"]
mod overlay;
#[path = "contained_workspace_sink_paths.rs"]
mod paths;
#[path = "contained_workspace_sink_plan.rs"]
mod plan_check;
#[path = "contained_workspace_sink_process.rs"]
mod process;
#[path = "contained_readonly_program.rs"]
mod program;
#[path = "contained_pytest_readonly_sink.rs"]
mod pytest;
#[path = "contained_readonly_sink.rs"]
mod readonly;
#[path = "contained_workspace_sink_roots.rs"]
mod roots;
#[path = "contained_workspace_sink_launch.rs"]
mod runner;
#[path = "contained_workspace_sink_secrets.rs"]
mod secrets;
#[path = "contained_workspace_sink_self_check.rs"]
mod self_check;
#[path = "contained_workspace_sink_request.rs"]
mod snapshot;
#[path = "contained_workspace_sink_split.rs"]
mod split;
#[path = "contained_workspace_sink_terminal.rs"]
mod terminal;
#[path = "contained_workspace_sink_upstream.rs"]
mod upstream;
#[path = "contained_vitest_sink.rs"]
mod vitest;
#[path = "contained_workspace_sink_worktree.rs"]
mod worktree;
#[path = "contained_workspace_sink_wrapper.rs"]
mod wrapper;
#[path = "contained_workspace_sink_written.rs"]
mod written;

use paths::{expand_user, py_normal, search_path, wire_path};
pub(crate) use plan_check::launcher_binding;
use plan_check::{plan_paths, sibling_root, validated_plan};
use runner::{bootstrap_init, Launch, PrivateRoot};
use snapshot::read_request;

pub(crate) use directory::directory_change;
#[cfg(unix)]
pub(crate) use envelope::conformance as envelope_probe;
pub(crate) use envelope::{run as run_envelope, VERB as ENVELOPE_VERB};
#[cfg(all(unix, test))]
pub(crate) use filters::matched;
pub(crate) use filters::matched_with_limits;
#[cfg(unix)]
pub(crate) use filters::matched_within;
use guard_command::contained_box_view::{lends_again, open_lending};
use guard_command::contained_expectation::{same_chain, workspace_chain};
use guard_command::contained_stage_clock::{self as clock, Stage};
pub(crate) use plan_check::entered_sibling;
pub(crate) use process::{launch, supervise_backend};
#[cfg(test)]
pub(crate) use readonly::readonly_route;
pub(crate) use readonly::readonly_shape;
#[cfg(test)]
pub(crate) use split::PUBLISH_REASON;

#[cfg(target_os = "macos")]
pub(crate) use runner::{close_for_launcher, open_for_launcher};

pub(crate) const SINK_COMMAND: &str = "contained-workspace-sink";
pub(crate) const LAUNCH_COMMAND: &str = "contained-workspace-launch";
pub(crate) const WORKSPACE_REASON: &str = "native_workspace_containment_required";
pub(crate) const WORKSPACE_PROFILE: &str = "workspace-contained-v1";
const AUTHORIZATION_FAILED: &str = "contained_run_authorization_failed";
const AUTHORIZATION_MESSAGE: &str =
    "Guard could not authorize the remaining contained command. Any previously authorized host-side setup may already have completed; no unapproved command ran outside the sandbox.";
const INVALID_COMMAND: &str = "pytest_restricted_invalid_command";
const SANDBOX_UNAVAILABLE: &str = "pytest_restricted_sandbox_unavailable";
const PLAN_MISMATCH: &str = "The workspace sandbox plan does not match the authorized command.";
const INVALID_PLAN: &str = "Invalid workspace sandbox plan.";
const READS_CHANGED: &str = "A file the sandbox was to read changed before it started.";
use guard_command::workspace_launch::PLAN_FIELDS;
/// Preparing a run indexes the trees it may read; on a loaded host that can
/// outlast a hook's 9 s. Matches `BOOTSTRAP_TIMEOUT`.
const NATIVE_BUDGET_MILLISECONDS: u64 = 30_000;
const AUTHORIZE_BUDGET: Duration = Duration::from_secs(10);
const IDENTITY_TIMEOUT: Duration = Duration::from_secs(10);
const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(30);
const RUN_TIMEOUT_SECONDS: u64 = 30 * 60;
/// Names besides `GIT_*` the trusted-Git resolution reads.
const GIT_SNAPSHOT_NAMES: [&str; 8] = [
    "SSH_ASKPASS",
    "PATH",
    "HOME",
    "XDG_CONFIG_HOME",
    "PAGER",
    "USERPROFILE",
    "SYSTEMROOT",
    "WINDIR",
];
#[cfg(target_os = "macos")]
const HOST_BACKEND: Option<&str> = Some(guard_command::workspace_launch::MAC_BACKEND);
#[cfg(target_os = "linux")]
const HOST_BACKEND: Option<&str> = Some(guard_command::workspace_launch::LINUX_BACKEND);
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
const HOST_BACKEND: Option<&str> = None;
const HOST_PLATFORM: &str = if cfg!(target_os = "macos") {
    "darwin"
} else {
    "linux"
};

/// Why the sink stopped: printed as `reason: message`, exiting `exit_code`.
#[derive(Debug)]
pub(crate) struct Failure {
    reason: String,
    message: String,
    exit_code: i32,
    /// Which refusal site raised it: a fixed identifier, never text from the call. Recorded on
    /// the failure event so the sites that share one reason code can be told apart.
    site: Option<&'static str>,
    /// The fixed part of `message` when the rest is operating-system error
    /// text, so one stop site keeps one digest whatever the error was.
    fixed_part: Option<String>,
}

/// Two failures are the same when the agent is told the same thing; the site is a record only.
impl PartialEq for Failure {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && self.message == other.message
            && self.exit_code == other.exit_code
    }
}

impl Failure {
    fn new(reason: &str, message: impl Into<String>) -> Self {
        Self::with_exit(reason, message, 126)
    }

    fn with_exit(reason: &str, message: impl Into<String>, exit_code: i32) -> Self {
        Self {
            reason: reason.to_owned(),
            message: message.into(),
            exit_code,
            site: None,
            fixed_part: None,
        }
    }

    fn unauthorized() -> Self {
        Self::new(AUTHORIZATION_FAILED, AUTHORIZATION_MESSAGE)
    }

    /// [`Self::unauthorized`], naming the refusal site that raised it.
    fn unauthorized_at(site: &'static str) -> Self {
        Self {
            site: Some(site),
            ..Self::unauthorized()
        }
    }

    fn invalid(message: &str) -> Self {
        Self::new(INVALID_COMMAND, message)
    }
}

type Outcome<T> = Result<T, Failure>;

struct Arguments {
    harness: String,
    guard_home: PathBuf,
    workspace: PathBuf,
    request_file: PathBuf,
    request_sha256: String,
    home: PathBuf,
}

impl Arguments {
    fn parse(args: &[String]) -> Option<Self> {
        let mut values: BTreeMap<&str, &str> = BTreeMap::new();
        let mut pairs = args.chunks_exact(2);
        for pair in pairs.by_ref() {
            let name = pair[0].strip_prefix("--")?;
            if values.insert(name, pair[1].as_str()).is_some() {
                return None;
            }
        }
        if !pairs.remainder().is_empty() || values.len() != 6 {
            return None;
        }
        Some(Self {
            harness: (*values.get("harness")?).to_owned(),
            guard_home: PathBuf::from(values.get("guard-home")?),
            workspace: PathBuf::from(values.get("workspace")?),
            request_file: PathBuf::from(values.get("request-file")?),
            request_sha256: (*values.get("request-sha256")?).to_owned(),
            home: PathBuf::from(values.get("home")?),
        })
    }
}

/// The CLI connects a private socket to stdin. After the exclusive claim
/// request registration for a cold start or a workspace with its own policy.
/// A live home publisher alone does not establish coverage of that overlay.
fn ensure_publisher(home: &Path, workspace: &Path) -> Outcome<()> {
    use crate::policy_store::policy_store_direct_lane::subdirectory::overlay_absent;
    use nix::sys::socket::{recv, send, MsgFlags};
    use std::os::fd::AsRawFd;

    let fd = std::io::stdin().as_raw_fd();
    let request = if overlay_absent(workspace) && crate::posix_hook_ack::publisher_live(home) {
        b"L"
    } else {
        b"P"
    };
    let failure = || Failure::unauthorized_at("cli_publisher_unavailable");
    if send(fd, request, MsgFlags::MSG_DONTWAIT) != Ok(1) {
        return Err(failure());
    }
    let until = Instant::now() + Duration::from_secs(30);
    let mut reply = [0; 1];
    loop {
        match recv(fd, &mut reply, MsgFlags::MSG_DONTWAIT) {
            Ok(1) if reply == *b"+" => return Ok(()),
            Err(nix::errno::Errno::EAGAIN) if Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(10));
            }
            _ => return Err(failure()),
        }
    }
}

fn sink(
    arguments: &Arguments,
    cli: bool,
    signals: &process::Signals,
    seen: &mut failure_record::Seen,
) -> Outcome<i32> {
    let workspace = std::fs::canonicalize(&arguments.workspace)
        .ok()
        .filter(|path| path.is_dir())
        .ok_or_else(|| Failure::unauthorized_at("workspace_not_a_folder"))?;
    if std::env::current_dir()
        .and_then(std::fs::canonicalize)
        .ok()
        .as_ref()
        != Some(&workspace)
    {
        return Err(Failure::unauthorized_at("request_digest_or_workspace"));
    }
    let payload = read_request(
        &arguments.request_file,
        &arguments.request_sha256,
        &workspace,
    )?;
    if cli {
        ensure_publisher(&arguments.guard_home, &workspace)?;
    }
    let authority = Authority {
        arguments,
        workspace: path_text(&workspace)?,
        diagnosis: Default::default(),
        run_id: seen.run.as_ref().map(|run| run.run_id.clone()),
    };
    seen.payload = Some(payload.clone());
    let ran = authority
        .authorize(&payload)
        .ok_or_else(|| Failure::unauthorized_at("first_authorize"))
        .and_then(|receipt| {
            seen.kind = failure_record::kind(&receipt);
            failure_record::started(arguments, seen);
            wrapper::contained(&payload, &workspace, &authority, &receipt, signals)
        });
    // The ask that stopped the run is the last one made.
    seen.diagnosis = authority.diagnosis.take();
    ran
}

fn path_text(path: &Path) -> Outcome<String> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| Failure::unauthorized_at("path_not_text"))
}

/// Asks the live resident for the receipt of the call as this sink sees it.
struct Authority<'a> {
    arguments: &'a Arguments,
    workspace: String,
    /// How the latest ask went, for a failure record.
    diagnosis: std::cell::RefCell<failure_record::Diagnosis>,
    /// Names this run in every denial the box logs for it.
    run_id: Option<String>,
}

impl Authority<'_> {
    /// The resident's harness response for `payload`, receipt only, stamped
    /// with the environment this process launches the command from, or the
    /// daemon's when the resident does not answer.
    fn authorize(&self, payload: &Map<String, Value>) -> Option<Map<String, Value>> {
        self.authorize_as(Stage::Decision, payload)
    }

    /// [`Self::authorize`], timed as `stage`.
    fn authorize_as(
        &self,
        stage: Stage,
        payload: &Map<String, Value>,
    ) -> Option<Map<String, Value>> {
        let _timer = clock::start(stage);
        let deadline = Instant::now() + AUTHORIZE_BUDGET;
        split::settle_receipt(
            || self.ask_and_record(payload, deadline),
            std::thread::sleep,
            split::RetryScope::Receipt(deadline),
        )
    }

    fn ask_and_record(
        &self,
        payload: &Map<String, Value>,
        deadline: Instant,
    ) -> Option<Map<String, Value>> {
        let asked = Instant::now();
        let answer = self.ask(payload, deadline);
        *self.diagnosis.borrow_mut() = failure_record::Diagnosis {
            cause: answer
                .is_none()
                .then(|| failure_record::NO_ANSWER.to_owned()),
            direct_defer: None,
            authority_elapsed_ms: u64::try_from(asked.elapsed().as_millis()).ok(),
            message_digest: None,
        };
        answer
    }

    fn ask(&self, payload: &Map<String, Value>, deadline: Instant) -> Option<Map<String, Value>> {
        let mut asked = payload.clone();
        asked.insert(RECEIPT_ONLY_FIELD.to_owned(), Value::Bool(true));
        let text = serde_json::to_string(&asked).ok()?;
        let environment = crate::hook_env_stamp::current_environment();
        let crate::hook_env_stamp::Stamp::Text(stamped) =
            crate::hook_env_stamp::stamp_hook_input_text(&text, &environment)
        else {
            return None;
        };
        let remaining = deadline.checked_duration_since(Instant::now())?;
        let arguments = self.arguments;
        // The resident gets half the budget, so a deferral leaves the daemon
        // the rest, as the hook bridges split it.
        let answer = crate::codex_hook_bridge_direct::resident_hook_answer(
            &arguments.harness,
            &arguments.guard_home,
            &arguments.home,
            &self.workspace,
            &stamped,
            deadline - remaining / 2,
        )
        .or_else(|| daemon::daemon_answer(arguments, &self.workspace, &stamped, deadline))?;
        match serde_json::from_str(&answer).ok()? {
            Value::Object(response) => Some(response),
            _ => None,
        }
    }
}

use guard_command::contained_expectation::workspace_receipt as receipt_matches;

/// Run the command in the box rooted at `workspace`, noting a folder the
/// launch could not search so the next hook reviews it.
fn run_workspace_contained(
    payload: &Map<String, Value>,
    workspace: &Path,
    authority: &Authority<'_>,
    first_receipt: &Map<String, Value>,
    signals: &process::Signals,
) -> Outcome<i32> {
    run_in_box(payload, workspace, authority, first_receipt, signals).map_err(|failure| {
        folder_refusal::remember(failure, &authority.arguments.guard_home, workspace)
    })
}

fn run_in_box(
    payload: &Map<String, Value>,
    workspace: &Path,
    authority: &Authority<'_>,
    first_receipt: &Map<String, Value>,
    signals: &process::Signals,
) -> Outcome<i32> {
    let command = payload
        .get("tool_input")
        .and_then(|input| input.get("command"))
        .and_then(Value::as_str)
        .ok_or_else(|| Failure::invalid("Invalid workspace sandbox request."))?;
    let chain = workspace_chain(first_receipt);
    if chain == Some("worktree") {
        return worktree::run(payload, workspace, authority, first_receipt, signals);
    }
    if chain == Some("written") {
        return written::run(payload, workspace, authority, first_receipt, signals);
    }
    // The session workspace, or the sibling repository the call is anchored
    // in; authority is still asked from the session workspace.
    let root = path_text(workspace)?;
    let home = wire_path(&authority.arguments.home);
    let git_environment: Map<String, Value> = environment()
        .into_iter()
        .filter(|(name, _)| name.starts_with("GIT_CONFIG") || name == "XDG_CONFIG_HOME")
        .map(|(name, value)| (name, Value::String(value)))
        .collect();
    let grants = Stage::RootsAndGrants;
    let store = clock::time(grants, || {
        grant::request(&authority.arguments.guard_home, &home, &root, command)
    })?;
    // The Git steps after the checks run on the host, so no grant widens them.
    let publish = chain == Some("publish");
    let decided = if publish {
        None
    } else {
        clock::time(grants, || grant::decided(&store))?
    };
    let entry = guard_command::contained_entry::enabled(
        Some(&authority.arguments.guard_home),
        &authority.arguments.harness,
    );
    // Declared before anything is moved aside, so it ends last.
    let _cleanup = crate::contained_background::AfterRun::new(&authority.arguments.guard_home);
    let (session_reads, session_tmp) = clock::time(grants, || {
        crate::contained_prompt_grants::session_inputs(
            entry,
            &authority.arguments.guard_home,
            &authority.arguments.harness,
            payload,
        )
    });
    let mut input = json!({
        "text": command,
        "workspace": root,
        "cwd": root,
        "platform": HOST_PLATFORM,
        "home": home,
        "git_environment": git_environment,
        "publish_suffix": publish,
        // Read from the same Guard home the decision used; the second
        // receipt below still has to bind this exact command.
        "contained_entry": entry,
    });
    let expected = match &decided {
        Some(decided) => {
            input["grant"] = grant::prepare_input(decided);
            Some(grant::expected(decided, &home)?)
        }
        None => None,
    };
    // Planning and the plan's check see what the hook's check saw.
    let view_payload = Value::Object(payload.clone());
    let harness = authority.arguments.harness.as_str();
    let guard = Some(authority.arguments.guard_home.as_path());
    let session = crate::contained_prompt_grants::session_of(harness, &view_payload);
    let (folder, user) = (Path::new(&root), Some(Path::new(&home)));
    let _view = open_lending(command, guard, harness, session, folder, user);
    let mut plan = clock::time(Stage::Profile, || {
        let plan = native("prepare_workspace_contained", input)?;
        validated_plan(
            plan,
            command,
            &root,
            publish,
            expected.as_ref(),
            Some(&home),
        )
    })?;
    // Taken before the second receipt judges the loan again, as the plan's own
    // pins are taken before its grants are.
    let lent = guard_command::contained_box_view::lent();
    plan.pinned_reads.extend(plan_check::pin_lent(&lent));
    // A second receipt taken after planning must still bind the same evidence.
    let second = authority
        .authorize_as(Stage::SinkReceipt, payload)
        .filter(receipt_matches)
        .ok_or_else(|| {
            Failure::invalid("Guard could not re-authorize this workspace sandbox execution.")
        })?;
    entry_check::finished(&second)?;
    if !same_chain(&second, first_receipt) {
        return Err(Failure::invalid(
            "The command evidence changed before launch.",
        ));
    }
    if !lends_again(command, guard, harness, session, folder, user) {
        return Err(Failure::invalid(READS_CHANGED));
    }
    let recheck = || {
        clock::time(grants, || {
            grant::unchanged(&decided, grant::decided(&store))?;
            let confirmed = decided
                .as_ref()
                .map(|first| grant::expected(first, &home))
                .transpose()?;
            if confirmed != expected {
                return Err(Failure::invalid(
                    crate::local_cli_hook_contained::GRANT_CHANGED,
                ));
            }
            Ok(())
        })
    };
    if !publish {
        recheck()?;
    }
    let authorized = Path::new(&authority.workspace);
    let (granted_roots, session_reads) = clock::time(grants, || {
        let granted_roots = roots::granted(
            entry,
            first_receipt,
            &second,
            authority.arguments,
            authorized,
        );
        let lent = lent
            .iter()
            .filter_map(|path| path.to_str().map(str::to_owned));
        // What the person named in a prompt comes first. `open_lending` lends
        // nothing that would not fit behind it.
        let session_reads = session_reads.into_iter().chain(lent).collect();
        let session_reads = roots::read_roots(&granted_roots, session_reads);
        (granted_roots, session_reads)
    });
    let exec_roots = plan_paths(&plan.exec_roots)?;
    let mut write_denials = plan_paths(&plan.write_denials)?;
    // A Guard home inside the workspace holds the contained-entry gate and the
    // store, so no run may write it or rename a directory above it.
    if let Some(inside) = guard_command::contained_entry::guard_home_within(
        workspace,
        &authority.arguments.guard_home,
    ) {
        write_denials.push(wire_path(&inside));
    }
    // Declared before what it times, so it ends after the box's values drop.
    let teardown = clock::Deferred::new(Stage::Teardown);
    let preparing = clock::start(Stage::Profile);
    let private = PrivateRoot::create().ok_or_else(|| {
        Failure::new(
            SANDBOX_UNAVAILABLE,
            "The workspace sandbox directory is unavailable.",
        )
    })?;
    signals.clean_up(private.path.clone());
    plan_check::link_home_reads(
        &private.path.join("home"),
        &authority.arguments.home,
        &plan.pinned_reads,
    );
    grant::link_state(&private.path, expected.as_ref(), &plan.capabilities)?;
    let egress = egress::open(authority.arguments, payload, &root);
    let session = payload
        .get("session_id")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let journal = journal::Keeper::open(&authority.arguments.guard_home, session)?;
    drop(preparing);
    let recheck_grant = || if decided.is_some() { recheck() } else { Ok(()) };
    let mut launch = Launch {
        recheck_grant: &recheck_grant,
        plan: &plan,
        workspace,
        workspace_text: &root,
        home: &home,
        guard_home: &authority.arguments.guard_home,
        private: &private,
        exec_roots: &exec_roots,
        write_denials: &write_denials,
        session_reads: &session_reads,
        approved_reads: &granted_roots,
        session_tmp: session_tmp.as_deref(),
        derive_roots: entry,
        signals,
        loopback: grant::LoopbackNote::new(&store, decided.as_ref()),
        egress: egress.as_ref(),
        run_id: authority.run_id.as_deref(),
        journal: &journal,
        upstream_refused: std::cell::Cell::new(None),
        config_refused: std::cell::Cell::new(None),
        git_unchecked: std::cell::Cell::new(false),
    };
    // Declared after the box's values, so on every exit it drops first and
    // the teardown interval covers their drops, early returns included.
    let _teardown_on_exit = teardown.begin_on_drop();
    self_check::gate(&mut launch, authority.arguments, session, &root)?;
    if let Some(prefix) = &plan.prefix {
        // `prefix && git init && rest`: a failed prefix ends the command.
        let exit_code = launch.contained(&plan_check::shell_argv(prefix)?)?;
        if exit_code != 0 {
            return Ok(exit_code);
        }
        if launch.git_unchecked.get() {
            return Err(unchecked_git());
        }
    }
    if let Some(arguments) = &plan.bootstrap {
        bootstrap_init(arguments, workspace, &private)?;
        if plan.argv.last().is_none_or(String::is_empty) {
            return Ok(0);
        }
    }
    signals.want_terminal(terminal::needed(command));
    let ran = launch.contained(&plan.argv);
    signals.want_terminal(false);
    let mut exit_code = ran?;
    if launch.git_unchecked.get() {
        // Everything below may start Git outside the box.
        return match &plan.suffix {
            Some(_) if exit_code == 0 => Err(unchecked_git()),
            _ => Ok(exit_code),
        };
    }
    if exit_code == 0 {
        if let Some(note) = guard_command::skipped_hook_notice(command, workspace) {
            let _ =
                std::io::Write::write_all(&mut std::io::stderr(), format!("{note}\n").as_bytes());
        }
    }
    if let Some(held) = launch.upstream_refused.get() {
        upstream::record_refused(command, workspace, &private.path, &signals.output, held);
    }
    if let Some(held) = launch.config_refused.get() {
        let guard_home = &authority.arguments.guard_home;
        let output = &signals.output;
        if config_held::record_refused(
            command,
            workspace,
            &private.path,
            guard_home,
            session,
            output,
            held,
        ) {
            exit_code = 0;
        }
    }
    if entry && exit_code != 0 {
        let asked = roots::propose(authority.arguments, authorized, command, &granted_roots);
        if let Some(sentence) = roots::sentence(&asked) {
            use std::io::Write as _;
            let _ = writeln!(std::io::stderr().lock(), "{sentence}");
        }
    }
    match &plan.suffix {
        Some(suffix) if exit_code == 0 => {
            split::run_publish_steps(payload, suffix, workspace, authority, signals)
        }
        _ => Ok(exit_code),
    }
}

/// Run a restricted-execution operation in process: its value, or the
/// failure it named.
fn native(operation: &str, mut input: Value) -> Outcome<Value> {
    input["search_path"] = Value::String(search_path());
    match crate::restricted_pytest_op::evaluate(operation, &input, &native_budget()) {
        Ok(reply) => envelope(reply),
        Err(code) => Err(unavailable(code)),
    }
}

/// The checks of a chain ran, but Git's data after them is not known.
fn unchecked_git() -> Failure {
    Failure::new(
        SANDBOX_UNAVAILABLE,
        "The first part of this command ran. The Git steps after it did not run, because HOL Guard could not finish checking Git's data first.",
    )
}

fn native_budget() -> crate::request_context_op::Budget {
    crate::request_context_op::Budget::sink_milliseconds(NATIVE_BUDGET_MILLISECONDS)
}

fn unavailable(code: &str) -> Failure {
    Failure::new(
        SANDBOX_UNAVAILABLE,
        format!(
            "Native restricted execution preparation is unavailable ({code}); execution was not started."
        ),
    )
}

/// The process environment, as text.
fn environment() -> Vec<(String, String)> {
    std::env::vars_os()
        .filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)))
        .collect()
}

#[cfg(test)]
#[path = "contained_workspace_sink_authorization_tests.rs"]
mod authorization_tests;
#[cfg(test)]
#[path = "contained_workspace_sink_tests.rs"]
mod tests;
