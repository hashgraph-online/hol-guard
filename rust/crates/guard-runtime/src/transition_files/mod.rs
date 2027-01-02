//! `transition_files` - the file transaction behind a runtime transition and
//! an adapter install publish.
//!
//! Ported from `RuntimeTransition._compare`, `RuntimeTransition._write_file`
//! and `PreparedHarnessInstall.publish`. A change names one absolute file, the
//! bytes and mode it held before and should hold after, and how it is
//! replaced. `compare` proves every file still holds one generation, `write`
//! publishes one generation of one file, and `publish` runs the whole plan:
//! compare, write each file after re-comparing it, compare the result, and on
//! failure restore what it wrote.
//!
//! Each write hands back the Codex mutation identity record, in order,
//! interleaved with the index of every file written so the caller's
//! `on_write` sees the same sequence; `journal` appends those records to the
//! owning transaction's journal. One fact stays with the asking interpreter:
//! which directories are its own package roots (`package_roots`).

mod adapter_publication;
mod config_scope;
mod digest_cache;
mod inspect;
mod journal;
mod lease;
mod lock_files;
mod merge_dependency;
mod output;
mod owned;
mod owned_locks;
mod owned_ops;
mod publication;
mod publication_abort;
mod publication_artifact_generation;
mod publication_authorize;
mod publication_baseline;
mod publication_commit;
mod publication_coordinate;
mod publication_files;
mod publication_generation;
mod publication_inspect_runtime;
mod publication_inverse_pinned;
mod publication_inverse_plan;
mod publication_inverse_prepare;
mod publication_inverse_publish;
mod publication_inverse_registry;
mod publication_io;
mod publication_lean;
mod publication_observe;
mod publication_observe_check;
mod publication_observe_legacy;
mod publication_observe_run;
mod publication_observer;
mod publication_pin_executable;
mod publication_pin_stamp;
mod publication_prepare_request;
mod publication_proof;
mod publication_receipt;
mod publication_recovery_prepare;
mod publication_repair_binding;
mod publication_repair_files;
mod publication_repair_plan;
mod publication_repair_prepare;
mod publication_repair_publish;
mod publication_repair_request;
mod publication_request;
pub(crate) mod publication_request_policy;
mod publication_runtime_compare;
mod publication_short_replies;
mod publication_target;
mod python_equal;
mod repair_claims;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_owned;
#[cfg(test)]
mod tests_owned_locks;
#[cfg(test)]
mod tests_publication_artifact_generation;
#[cfg(test)]
mod tests_publication_authorize;
#[cfg(test)]
mod tests_publication_inspect_runtime;
#[cfg(test)]
mod tests_publication_inverse_plan;
#[cfg(test)]
mod tests_publication_pin_executable;
#[cfg(test)]
mod tests_publication_prepare_request;
#[cfg(test)]
mod tests_publication_proof;
#[cfg(test)]
mod tests_publication_repair_plan;
#[cfg(test)]
mod tests_publication_repair_request;
#[cfg(test)]
mod tests_publication_request_policy;
#[cfg(test)]
mod tests_publication_runtime_compare;
#[cfg(test)]
mod tests_publication_target;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use crate::runner_authority_op::{KindResult, ERR_INVALID};

pub(crate) use adapter_publication::{publish_request, AdapterPublication};
pub(crate) use config_scope::{with_lifecycle_locks, within as within_config_scope, HeldDirectory};
pub(crate) use inspect::resolve_lenient;
pub(crate) use lease::{hold_install_lock, hold_opencode_lock};
#[cfg(test)]
pub(crate) use output::faults;
pub(crate) use output::{managed_write, remove_no_follow, write_no_follow};
pub(crate) use owned::{recover as recover_publication, with_owned, Owner, Spec as OwnedSpec};
pub(crate) use owned_locks::Failure as OwnedFailure;
pub(crate) use owned_ops::with_registered;
pub(crate) use publication_recovery_prepare::{prepare_recovery, prepare_review};
pub(crate) use publication_repair_binding::{bind_repair_verification, compare_repair};
pub(crate) use publication_repair_plan::{checked_capture, verify_captured_repair};
pub(crate) use publication_repair_publish::plan_legacy_repair;
pub(crate) use publication_repair_request::{
    build_review_fields, check_reviewed_plan, checked_inverse_capture, rebuild_reviewed_inverse,
};
pub(crate) use publication_request::{read_review_artifact, write_review_artifact};
pub(crate) use publication_request_policy::repair_transport;
pub(crate) use publication_short_replies::first_ask_due as short_replies_first_ask_due;

/// The plan sizes `_record_files` accepts, with room for an install that
/// publishes beside them.
const MAX_FILES: usize = 256;
const MAX_BUDGET_MS: u64 = 600_000;

/// Why a step stopped, in the exception the Python caller raises for it.
#[derive(Debug)]
pub(crate) enum Fault {
    /// `TransitionError(reason)`.
    Transition(&'static str),
    /// `CodexHookIntegrityError(code, message)`.
    Integrity(String, String),
    /// `TransitionError(reason, detail)` for a change no transition may record.
    Refused(String, Option<String>),
    /// `OSError`, with its errno when the platform reported one.
    Os(std::io::Error),
    /// `RuntimeError(message)`, as a retained config's TOML parse raises it.
    Runtime(String),
}

impl From<std::io::Error> for Fault {
    fn from(error: std::io::Error) -> Self {
        Self::Os(error)
    }
}

impl Fault {
    pub(crate) fn to_json(&self) -> Value {
        match self {
            Self::Transition(reason) => json!({ "transition": reason }),
            Self::Refused(reason, None) => json!({ "transition": reason }),
            Self::Refused(reason, Some(detail)) => {
                json!({ "transition": reason, "detail": detail })
            }
            Self::Integrity(code, message) => json!({ "integrity": code, "message": message }),
            Self::Os(error) => json!({ "os": error.to_string(), "errno": error.raw_os_error() }),
            Self::Runtime(message) => json!({ "runtime": message }),
            // Asked once a write has started, the question can no longer be
            // answered before the plan is published, so it refuses the file.
        }
    }
}

pub(crate) type Step<T> = Result<T, Fault>;

/// The deadlines the caller's context carried, as remaining milliseconds.
#[derive(Clone, Copy)]
pub(crate) struct Budget {
    inverse: Option<Instant>,
    forward: Option<Instant>,
    hook: Option<Instant>,
}

impl Budget {
    pub(crate) fn parse(value: Option<&Value>) -> Result<Self, &'static str> {
        let fields = match value {
            None | Some(Value::Null) => return Ok(Self::none()),
            Some(Value::Object(fields)) => fields,
            Some(_) => return Err(ERR_INVALID),
        };
        let now = Instant::now();
        let deadline = |key: &str| -> Result<Option<Instant>, &'static str> {
            match fields.get(key) {
                None | Some(Value::Null) => Ok(None),
                Some(value) => {
                    let millis = value.as_u64().ok_or(ERR_INVALID)?;
                    Ok(Some(now + Duration::from_millis(millis.min(MAX_BUDGET_MS))))
                }
            }
        };
        Ok(Self {
            inverse: deadline("inverse_ms")?,
            forward: deadline("forward_ms")?,
            hook: deadline("hook_ms")?,
        })
    }

    pub(crate) fn none() -> Self {
        Self {
            inverse: None,
            forward: None,
            hook: None,
        }
    }

    fn expired(deadline: Option<Instant>) -> bool {
        deadline.is_some_and(|deadline| Instant::now() >= deadline)
    }

    /// `_check_inverse_deadline`.
    pub(crate) fn inverse(&self) -> Step<()> {
        if Self::expired(self.inverse) {
            return Err(Fault::Transition("deadline_exceeded"));
        }
        Ok(())
    }

    /// The inverse budget, then the active transition's forward grant.
    pub(crate) fn forward(&self) -> Step<()> {
        self.inverse()?;
        if Self::expired(self.forward) {
            return Err(Fault::Transition("forward_authorization_expired"));
        }
        Ok(())
    }

    /// `check_hook_validation_deadline`.
    pub(crate) fn hook(&self) -> Step<()> {
        if Self::expired(self.hook) {
            return Err(Fault::Integrity(
                "codex_hook_validation_deadline_expired".to_owned(),
                "Codex hook identity validation exhausted the operation deadline.".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Everything one request carries besides the plan itself.
pub(crate) struct Ask {
    pub(crate) budget: Budget,
    pub(crate) package_roots: Vec<PathBuf>,
}

impl Ask {
    fn parse(args: &Map<String, Value>) -> Result<Self, &'static str> {
        let package_roots = match args.get("package_roots") {
            None => Vec::new(),
            Some(Value::Array(items)) => items
                .iter()
                .map(|item| item.as_str().map(PathBuf::from).ok_or(ERR_INVALID))
                .collect::<Result<_, _>>()?,
            Some(_) => return Err(ERR_INVALID),
        };
        Ok(Self {
            budget: Budget::parse(args.get("budget"))?,
            package_roots,
        })
    }
}

/// `runner_authority` kind `transition_files`.
pub(crate) fn dispatch(args: &Value) -> KindResult {
    let args = args.as_object().ok_or(ERR_INVALID)?;
    let op = args.get("op").and_then(Value::as_str).ok_or(ERR_INVALID)?;
    if op == "publish" {
        return publish_request(args).map(|publication| publication.answer);
    }
    let ask = Ask::parse(args)?;
    let generation = |key: &str| match args.get(key).and_then(Value::as_str) {
        Some(value @ ("before" | "after")) => Ok(value),
        _ => Err(ERR_INVALID),
    };
    let flag = |key: &str| args.get(key).and_then(Value::as_bool).unwrap_or(false);
    let files = || -> Result<&Vec<Value>, &'static str> {
        let files = args
            .get("files")
            .and_then(Value::as_array)
            .ok_or(ERR_INVALID)?;
        if files.len() > MAX_FILES {
            return Err(ERR_INVALID);
        }
        Ok(files)
    };
    match op {
        "compare" => {
            if let Err(fault) = checked(files()?) {
                return Ok(settle(Err(fault)));
            }
            let compared = compare(files()?, generation("generation")?, flag("inverse"), &ask);
            Ok(settle(compared.map(|()| Vec::new())))
        }
        "write" => {
            let change = args
                .get("change")
                .and_then(Value::as_object)
                .ok_or(ERR_INVALID)?;
            let generation = generation("generation")?;
            let written = checked([&Value::Object(change.clone())])
                .and_then(|()| write(change, generation, &ask));
            Ok(settle(written))
        }
        "publication_repair_plan" if flag("verify_before") => {
            Ok(publication_repair_plan::verify_before(args, &ask))
        }
        "publication_repair_claim_check" if flag("compare_bound") => {
            Ok(publication_repair_publish::compare_bound(args, &ask))
        }
        "publication_repair_publish" if flag("prepare_inverse") => {
            Ok(publication_repair_publish::dispatch(args, &ask, false))
        }
        "publication_repair_apply" => Ok(publication_repair_publish::dispatch(args, &ask, true)),
        "journal" => journal::dispatch(args),
        op if op.starts_with("owned_") => owned_ops::dispatch(op, args, &ask.budget),
        op @ ("lease_acquire" | "lease_release" | "lease_check") => lease::dispatch(op, args),
        op => publication_commit::dispatch(op, args, &ask.budget),
    }
}

/// Every change on its own meets the shape `TransitionFile.payload` checks.
fn checked<'a>(files: impl IntoIterator<Item = &'a Value>) -> Step<()> {
    for change in files {
        let change = change
            .as_object()
            .ok_or(Fault::Transition("files_invalid"))?;
        crate::runtime_transition_record::check_change(change)
            .map_err(|(reason, detail)| Fault::Refused(reason, detail))?;
    }
    Ok(())
}

fn settle(step: Step<Vec<Value>>) -> Value {
    match step {
        Ok(events) => json!({ "ok": true, "events": events }),
        Err(fault) => json!({ "error": fault.to_json(), "events": [] }),
    }
}

pub(crate) fn change_path(change: &Map<String, Value>) -> Step<PathBuf> {
    change
        .get("path")
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .ok_or(Fault::Transition("files_invalid"))
}

const FROZEN_EXECUTABLE_ROLE: &str = "frozen_executable";

/// Verify a frozen core by its authenticated digest and retain it as a read-only
/// publication dependency. Both verification passes stream the executable.
pub(crate) fn frozen_executable_dependency(
    executable: &Path,
    digest: &str,
    deadline: Instant,
) -> Step<Value> {
    let path = crate::grok_executable_paths::strip_verbatim(executable.to_path_buf());
    if !path.is_absolute() || inspect::resolve_lenient(&path) != path {
        return Err(Fault::Transition("file_target_changed"));
    }
    let parent = path
        .parent()
        .ok_or(Fault::Transition("file_target_invalid"))?;
    let metadata = std::fs::symlink_metadata(&path)?;
    let facts = crate::codex_hook_file_identity_op::FileFacts::of(&path, &metadata);
    let identity = json!({
        "path": path,
        "mode": facts.mode & 0o777,
        "size": facts.size,
        "owner_uid": facts.uid,
        "sha256": digest,
        "role": FROZEN_EXECUTABLE_ROLE,
    });
    let dependency = publication_repair_files::artifact(
        identity
            .as_object()
            .ok_or(Fault::Transition("artifact_dependency_invalid"))?,
        None,
    )?;
    let dependency = Value::Object(dependency);
    let ask = Ask {
        budget: Budget {
            inverse: Some(deadline),
            forward: Some(deadline),
            hook: Some(deadline),
        },
        package_roots: vec![parent.to_path_buf()],
    };
    compare(std::slice::from_ref(&dependency), "before", false, &ask)?;
    Ok(dependency)
}

fn mode_field(change: &Map<String, Value>, key: &str) -> Option<u32> {
    change
        .get(key)
        .and_then(Value::as_i64)
        .and_then(|mode| u32::try_from(mode).ok())
}

/// `RuntimeTransition._compare`.
pub(crate) fn compare(files: &[Value], generation: &str, inverse: bool, ask: &Ask) -> Step<()> {
    for change in files {
        ask.budget.inverse()?;
        let change = change
            .as_object()
            .ok_or(Fault::Transition("files_invalid"))?;
        let target = change_path(change)?;
        if !target.is_absolute() || inspect::resolve_lenient(&target) != target {
            return Err(Fault::Transition("file_target_changed"));
        }
        if change.contains_key("expected_digest") {
            inspect::validate_digest_dependency(change)?;
            compare_dependency(change, &target, ask)?;
            continue;
        }
        let current = inspect::snapshot(&target, &ask.budget)?;
        let expected = inspect::decode(change.get(generation))?;
        let after = if inverse {
            Some(inspect::decode(change.get("after"))?)
        } else {
            None
        };
        if current != expected && after.as_ref().is_none_or(|after| current != *after) {
            return Err(Fault::Transition("generation_changed"));
        }
        if current.is_some() && cfg!(unix) {
            let mode = inspect::mode_of(&target)?;
            let expected = mode_field(change, &format!("{generation}_mode"));
            let after = mode_field(change, "after_mode");
            if Some(mode) != expected && !(inverse && Some(mode) == after) {
                return Err(Fault::Transition("file_mode_changed"));
            }
        }
    }
    Ok(())
}

/// A pinned authority file or artifact: compared by digest, never written.
fn compare_dependency(change: &Map<String, Value>, target: &Path, ask: &Ask) -> Step<()> {
    let expected = change.get("expected_digest").and_then(Value::as_str);
    let before_mode = mode_field(change, "before_mode");
    if let Some(identity) = change.get("artifact_identity") {
        let invocation = change
            .get("invocation_identity")
            .filter(|value| !value.is_null());
        let before = invocation
            .map(|invocation| inspect::invocation_generation(target, invocation, &ask.budget))
            .transpose()?;
        let digest = inspect::artifact_digest(target, identity, before_mode, ask)?;
        if Some(digest.as_str()) != expected {
            return Err(Fault::Transition("generation_changed"));
        }
        if let (Some(invocation), Some(before)) = (invocation, before) {
            if inspect::invocation_generation(target, invocation, &ask.budget)? != before {
                return Err(Fault::Transition("invocation_generation_changed"));
            }
        }
        return Ok(());
    }
    match inspect::snapshot(target, &ask.budget)? {
        Some(bytes) if Some(inspect::sha256_hex(&bytes).as_str()) == expected => {}
        _ => return Err(Fault::Transition("generation_changed")),
    }
    if cfg!(unix) && Some(inspect::mode_of(target)?) != before_mode {
        return Err(Fault::Transition("file_mode_changed"));
    }
    Ok(())
}

fn changes_file(change: &Map<String, Value>) -> bool {
    change.get("before") != change.get("after")
        || change.get("before_mode") != change.get("after_mode")
}

/// `RuntimeTransition._write_file`: the mutation records it produced.
pub(crate) fn write(change: &Map<String, Value>, generation: &str, ask: &Ask) -> Step<Vec<Value>> {
    ask.budget.inverse()?;
    if !changes_file(change) {
        // Retained backups are compared as dependencies, never replaced.
        return Ok(Vec::new());
    }
    let target = change_path(change)?;
    let data = inspect::decode(change.get(generation))?;
    let mode = mode_field(change, &format!("{generation}_mode"))
        .ok_or(Fault::Transition("file_mode_invalid"))?;
    let no_follow = change.get("no_follow").and_then(Value::as_bool) == Some(true);
    let mut events = Vec::new();
    match (no_follow, data) {
        (true, None) => output::remove_no_follow(&target)?,
        (true, Some(data)) => output::write_no_follow(&target, &data, mode)?,
        (false, None) => events.push(output::restore_absent(&target)?),
        (false, Some(data)) => events.push(output::managed_write(&target, &data, mode)?),
    }
    ask.budget.inverse()?;
    Ok(events)
}
