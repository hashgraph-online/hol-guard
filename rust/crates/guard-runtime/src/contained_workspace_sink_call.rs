//! What every platform's `contained-workspace-sink` shares: its arguments, why
//! it stops and how it asks for the receipt it runs under.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use guard_command::contained_stage_clock::{self as clock, Stage};
use serde_json::{Map, Value};

use super::{daemon, failure_record};
use crate::contained_test_request::{receipt_retry, RECEIPT_ONLY_FIELD, RETRIES};

pub(super) const AUTHORIZATION_FAILED: &str = "contained_run_authorization_failed";
pub(super) const AUTHORIZATION_MESSAGE: &str =
    "Guard could not authorize the remaining contained command. Any previously authorized host-side setup may already have completed; no unapproved command ran outside the sandbox.";
pub(super) const INVALID_COMMAND: &str = "pytest_restricted_invalid_command";
pub(super) const AUTHORIZE_BUDGET: Duration = Duration::from_secs(10);

/// Why the sink stopped: printed as `reason: message`, exiting `exit_code`.
#[derive(Debug)]
pub(crate) struct Failure {
    pub(super) reason: String,
    pub(super) message: String,
    pub(super) exit_code: i32,
    /// Which refusal site raised it: a fixed identifier, never text from the call. Recorded on
    /// the failure event so the sites that share one reason code can be told apart.
    pub(super) site: Option<&'static str>,
    /// The fixed part of `message` when the rest is operating-system error
    /// text, so one stop site keeps one digest whatever the error was.
    pub(super) fixed_part: Option<String>,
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
    pub(super) fn new(reason: &str, message: impl Into<String>) -> Self {
        Self::with_exit(reason, message, 126)
    }

    pub(super) fn with_exit(reason: &str, message: impl Into<String>, exit_code: i32) -> Self {
        Self {
            reason: reason.to_owned(),
            message: message.into(),
            exit_code,
            site: None,
            fixed_part: None,
        }
    }

    pub(super) fn unauthorized() -> Self {
        Self::new(AUTHORIZATION_FAILED, AUTHORIZATION_MESSAGE)
    }

    /// [`Self::unauthorized`], naming the refusal site that raised it.
    pub(super) fn unauthorized_at(site: &'static str) -> Self {
        Self {
            site: Some(site),
            ..Self::unauthorized()
        }
    }

    pub(super) fn invalid(message: &str) -> Self {
        Self::new(INVALID_COMMAND, message)
    }
}

pub(super) type Outcome<T> = Result<T, Failure>;

pub(super) struct Arguments {
    pub(super) harness: String,
    pub(super) guard_home: PathBuf,
    pub(super) workspace: PathBuf,
    pub(super) request_file: PathBuf,
    pub(super) request_sha256: String,
    pub(super) home: PathBuf,
}

impl Arguments {
    pub(super) fn parse(args: &[String]) -> Option<Self> {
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

pub(super) enum RetryScope {
    // No answer can mean a refused daemon challenge. Only retry an
    // explicit outage, and share the original budget across attempts.
    Receipt(Instant),
    // Host steps already retry a missing response after contained checks.
    HostStep,
}

pub(super) fn settle_receipt(
    mut authorize: impl FnMut() -> Option<Map<String, Value>>,
    pause: impl Fn(Duration),
    scope: RetryScope,
) -> Option<Map<String, Value>> {
    let mut started = Instant::now();
    let mut response = authorize();
    for delay in RETRIES {
        let remaining = match scope {
            RetryScope::Receipt(end) => Some(end.saturating_duration_since(Instant::now())),
            RetryScope::HostStep => None,
        };
        if !receipt_retry(response.as_ref(), started.elapsed(), remaining, delay) {
            break;
        }
        pause(delay);
        started = Instant::now();
        response = authorize();
    }
    response
}

pub(super) fn path_text(path: &Path) -> Outcome<String> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| Failure::unauthorized_at("path_not_text"))
}

/// Asks the live resident for the receipt of the call as this sink sees it.
pub(super) struct Authority<'a> {
    pub(super) arguments: &'a Arguments,
    pub(super) workspace: String,
    /// How the latest ask went, for a failure record.
    pub(super) diagnosis: std::cell::RefCell<failure_record::Diagnosis>,
    /// Names this run in every denial the box logs for it.
    pub(super) run_id: Option<String>,
}

impl<'a> Authority<'a> {
    pub(super) fn new(arguments: &'a Arguments, workspace: String, run_id: Option<String>) -> Self {
        Self {
            arguments,
            workspace,
            diagnosis: Default::default(),
            run_id,
        }
    }

    /// How the last ask went: the one that stopped a run, when one did.
    pub(super) fn diagnosis(&self) -> failure_record::Diagnosis {
        self.diagnosis.take()
    }

    /// The resident's harness response for `payload`, receipt only, stamped
    /// with the environment this process launches the command from, or the
    /// daemon's when the resident does not answer.
    pub(super) fn authorize(&self, payload: &Map<String, Value>) -> Option<Map<String, Value>> {
        self.authorize_as(Stage::Decision, payload)
    }

    /// [`Self::authorize`], timed as `stage`.
    pub(super) fn authorize_as(
        &self,
        stage: Stage,
        payload: &Map<String, Value>,
    ) -> Option<Map<String, Value>> {
        let _timer = clock::start(stage);
        let deadline = Instant::now() + AUTHORIZE_BUDGET;
        settle_receipt(
            || self.ask_and_record(payload, deadline),
            std::thread::sleep,
            RetryScope::Receipt(deadline),
        )
    }

    pub(super) fn ask_and_record(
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

    pub(super) fn ask(
        &self,
        payload: &Map<String, Value>,
        deadline: Instant,
    ) -> Option<Map<String, Value>> {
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
