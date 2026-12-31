//! `publication_repair_request_plan`: the checks a captured repair request
//! must pass before its plan is rebuilt, ported from
//! `codex_hook_repair_request._plan_from_payload`, `_checked_files` and the
//! binding shape of `_inverse_from_payload`.
//!
//! A request artifact preserves a plan between preparation and approval.
//! Loading it never grants repair or selects another runtime: the plan must
//! be exactly the one the runtime derives from the same files, so a
//! normalization that would change a reviewed plan is refused.

use std::path::Path;

use base64::{
    alphabet,
    engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD},
    Engine,
};
use serde_json::{json, Map, Value};

use super::inspect::MAX_SNAPSHOT;
use super::publication::Call;
use super::publication_inverse_pinned::{bind, verify};
use super::publication_inverse_plan::plan_op;
use super::publication_inverse_prepare::prepare;
use super::publication_repair_plan::{canonical_uuid, payload, ACTION, SCHEMA};
use super::python_equal::python_equal;
use super::{resolve_lenient, Budget, Fault, Step};

/// Build the signed fields directly from the captured transition files.
pub(crate) fn build_review_fields(
    args: &Map<String, Value>,
    inverse: bool,
    budget: &Budget,
) -> Step<Map<String, Value>> {
    budget.inverse()?;
    let mut call = Call {
        args,
        budget,
        events: Vec::new(),
    };
    let mut checked = if inverse {
        plan_op(&mut call)?
    } else {
        super::publication_repair_plan::plan(&mut call)?
    };
    budget.inverse()?;
    Ok(Map::from_iter([
        ("plan".into(), checked["payload"].take()),
        ("subject".into(), checked["subject"].take()),
    ]))
}

const MAX_FILES: usize = 128;
const PLAN_INVALID: Fault = Fault::Transition("authority_repair_request_plan_invalid");
const CONTEXT_INVALID: Fault = Fault::Transition("authority_repair_request_context_invalid");
const FILES_INVALID: Fault = Fault::Transition("files_invalid");
const KEYS: [&str; 8] = [
    "schema",
    "action",
    "guard_home",
    "config_path",
    "operation_id",
    "files",
    "native_runtime",
    "verification_workspace",
];

const FILE_FIELDS: [&str; 7] = [
    "path",
    "before",
    "after",
    "before_mode",
    "after_mode",
    "kind",
    "no_follow",
];
const FILE_OPTIONAL: [&str; 3] = [
    "expected_digest",
    "artifact_identity",
    "invocation_identity",
];

/// Python decodes a snapshot with `validate=True`, which accepts trailing
/// bits a canonical encoder never writes.
fn tolerant() -> GeneralPurpose {
    GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
    )
}

/// A snapshot the caller decodes and encodes again must read back as written.
/// What cannot be decoded, or is over the snapshot cap, is the caller's own
/// `snapshot_invalid` / `snapshot_too_large` refusal, not this one.
fn snapshot_stable(value: Option<&Value>) -> bool {
    let Some(Value::String(text)) = value else {
        return true;
    };
    match tolerant().decode(text) {
        Ok(bytes) if bytes.len() <= MAX_SNAPSHOT => STANDARD.encode(bytes) == *text,
        _ => true,
    }
}

/// `plan.payload() != value`, per file: a file the caller decodes into a
/// transition file and writes out again must come back exactly as reviewed:
/// its path already resolved, `no_follow` spelled, no null optional pin and
/// each snapshot in canonical base64.
pub(super) fn normalized(item: &Value) -> bool {
    let Some(object) = item.as_object() else {
        return false;
    };
    let Some(path) = object.get("path").and_then(Value::as_str) else {
        return false;
    };
    Path::new(path).is_absolute()
        && resolve_lenient(Path::new(path)).to_string_lossy() == path
        && FILE_FIELDS.iter().all(|key| object.contains_key(*key))
        // `payload()` always writes `no_follow` as a bool.
        && object.get("no_follow").is_some_and(Value::is_boolean)
        && object.iter().all(|(key, value)| {
            FILE_FIELDS.contains(&key.as_str())
                || (FILE_OPTIONAL.contains(&key.as_str()) && !value.is_null())
        })
        && snapshot_stable(object.get("before"))
        && snapshot_stable(object.get("after"))
}

/// The runtime a plan names: exactly its path, size, mtime and digest.
fn native_shape(value: Option<&Value>) -> bool {
    let Some(Value::Object(native)) = value else {
        return false;
    };
    let integer = |key: &str| {
        native
            .get(key)
            .is_some_and(|number| number.is_i64() || number.is_u64())
    };
    let text = |key: &str| native.get(key).is_some_and(Value::is_string);
    native.len() == 4 && text("path") && text("sha256") && integer("size") && integer("mtime_ns")
}

/// `_checked_files`: one to 128 changes that form one transition record.
fn checked_files(value: Option<&Value>) -> Step<&Vec<Value>> {
    let files = value
        .and_then(Value::as_array)
        .filter(|files| !files.is_empty() && files.len() <= MAX_FILES)
        .filter(|files| files.iter().all(Value::is_object))
        .ok_or(FILES_INVALID)?;
    crate::runtime_transition_record::check_files(files)
        .map_err(|(reason, detail)| Fault::Refused(reason, detail))?;
    Ok(files)
}

/// The answer to one request: `kind` is `repair` for a missing-manifest
/// repair plan and `inverse` for a publication inverse plan, whose binding
/// the caller rebuilds from its own journal.
pub(super) fn plan(call: &mut Call<'_>) -> Step<Value> {
    let value = call.args.get("payload").ok_or(PLAN_INVALID)?;
    match call.text("kind")? {
        "repair" => repair(call, value),
        "inverse" => inverse(value),
        "inverse_bound" => bound(call, value),
        _ => Err(FILES_INVALID),
    }
}

/// The pinned launcher exposes only the read-only inverse reconstruction case.
pub(crate) fn rebuild_reviewed_inverse(args: &Map<String, Value>) -> Result<Value, String> {
    let budget = Budget::parse(args.get("budget")).map_err(str::to_owned)?;
    let call = Call {
        args,
        budget: &budget,
        events: Vec::new(),
    };
    let result = args
        .get("payload")
        .ok_or(PLAN_INVALID)
        .and_then(|value| rebuild(&call, value));
    Ok(match result {
        Ok(mut plan) => json!({"payload": plan["payload"].take()}),
        Err(fault) => json!({"artifact_error": fault.to_json()}),
    })
}

fn rebuild(call: &Call<'_>, reviewed: &Value) -> Step<Value> {
    inverse(reviewed)?;
    let mut args = Map::new();
    for key in [
        "home",
        "config",
        "context",
        "spec",
        "package_roots",
        "owner_launch",
    ] {
        if let Some(value) = call.args.get(key) {
            args.insert(key.to_owned(), value.clone());
        }
    }
    args.insert("operation_id".to_owned(), reviewed["operation_id"].clone());
    let fresh = prepare(&mut Call {
        args: &args,
        budget: call.budget,
        events: Vec::new(),
    })?;
    let plan = bind_inverse(call, args, fresh, reviewed)?;
    if !python_equal(&plan["payload"], reviewed) {
        return Err(PLAN_INVALID);
    }
    Ok(plan)
}

pub(super) fn bind_inverse(
    call: &Call<'_>,
    mut args: Map<String, Value>,
    mut fresh: Value,
    binding: &Value,
) -> Step<Value> {
    let step = |args: &Map<String, Value>, operation: fn(&mut Call<'_>) -> Step<Value>| {
        operation(&mut Call {
            args,
            budget: call.budget,
            events: Vec::new(),
        })
    };
    for (key, captured) in [
        ("config", "config"),
        ("interrupted_operation_id", "interrupted_operation_id"),
        (
            "resumed_inverse_operation_id",
            "resumed_inverse_operation_id",
        ),
        ("journal_sha256", "journal_sha256"),
        ("journal_identity", "journal_identity"),
        ("files", "changes"),
        ("file_identities", "change_identities"),
        ("dependencies", "dependencies"),
    ] {
        args.insert(key.to_owned(), fresh[captured].take());
    }
    step(&args, verify)?;
    for key in ["native_runtime", "verification_workspace"] {
        args.insert(key.to_owned(), binding[key].clone());
    }
    let mut bound = step(&args, bind)?;
    args.insert("dependencies".to_owned(), bound["files"].take());
    step(&args, verify)?;
    step(&args, plan_op)
}

/// Verify the inverse as captured, without deriving a new journal identity
/// or borrowing roots and deadlines from the reviewed artifact.
pub(crate) fn checked_inverse_capture(
    context: &Map<String, Value>,
    home: &str,
    config: &str,
    reviewed: &Value,
) -> Step<Value> {
    let ask = super::Ask::parse(context).map_err(|_| PLAN_INVALID)?;
    ask.budget.inverse()?;
    ask.budget.hook()?;
    let mut args = context.clone();
    args.insert("home".into(), json!(home));
    args.insert("config".into(), json!(config));
    for key in [
        "operation_id",
        "interrupted_operation_id",
        "resumed_inverse_operation_id",
        "journal_sha256",
        "journal_identity",
        "files",
        "file_identities",
        "dependencies",
        "native_runtime",
        "verification_workspace",
    ] {
        args.insert(key.into(), reviewed.get(key).ok_or(PLAN_INVALID)?.clone());
    }
    let mut call = Call {
        args: &args,
        budget: &ask.budget,
        events: Vec::new(),
    };
    let checked = plan_op(&mut call)?;
    if checked["payload"] != *reviewed {
        return Err(PLAN_INVALID);
    }
    verify(&mut call)?;
    ask.budget.hook()?;
    ask.budget.inverse()?;
    Ok(checked)
}

/// Resolve the captured plan in the same process that opened the private
/// review file. Use only live context for the inverse journal and root set.
pub(crate) fn check_reviewed_plan(
    context: &Map<String, Value>,
    home: &str,
    config: &str,
    is_inverse: bool,
    reviewed: &Value,
) -> Step<Value> {
    let ask = super::Ask::parse(context).map_err(|_| PLAN_INVALID)?;
    ask.budget.hook()?;
    ask.budget.inverse()?;
    let mut args = context.clone();
    args.insert("guard_home".into(), json!(home));
    args.insert("config_path".into(), json!(config));
    let call = Call {
        args: &args,
        budget: &ask.budget,
        events: Vec::new(),
    };
    let result = if is_inverse {
        if call.text("home")? != home || call.text("config")? != config {
            return Err(CONTEXT_INVALID);
        }
        rebuild(&call, reviewed)?
    } else {
        let (fields, index) = repair_fields(&call, reviewed)?;
        let (mut checked, _) = super::publication_repair_plan::checked_before(
            &fields,
            &ask,
            "authority_repair_request_plan_invalid",
            super::publication_receipt::load,
        )?;
        checked["change"] = json!(index);
        checked
    };
    ask.budget.hook()?;
    ask.budget.inverse()?;
    Ok(result)
}

/// The binding every inverse request carries, before it is rebuilt.
fn inverse(value: &Value) -> Step<Value> {
    let Value::Object(object) = value else {
        return Err(PLAN_INVALID);
    };
    let text = |key: &str| object.get(key).is_some_and(Value::is_string);
    let operation = object.get("operation_id").and_then(Value::as_str);
    if !native_shape(object.get("native_runtime"))
        || !operation.is_some_and(canonical_uuid)
        || !text("verification_workspace")
    {
        return Err(PLAN_INVALID);
    }
    Ok(Value::Null)
}

/// `_inverse_from_payload`'s last check: the plan the caller rebuilt from its
/// own journal, bound as the request names, is exactly the reviewed payload.
fn bound(call: &Call<'_>, value: &Value) -> Step<Value> {
    match call.args.get("bound") {
        Some(rebuilt) if python_equal(rebuilt, value) => Ok(Value::Null),
        _ => Err(PLAN_INVALID),
    }
}

/// `_plan_from_payload`: answers which of the files is the manifest change.
fn repair(call: &Call<'_>, value: &Value) -> Step<Value> {
    let (_, index) = repair_fields(call, value)?;
    Ok(json!({ "change": index }))
}

fn repair_fields(call: &Call<'_>, value: &Value) -> Step<(Map<String, Value>, usize)> {
    let Value::Object(object) = value else {
        return Err(PLAN_INVALID);
    };
    if object.len() != KEYS.len() || !KEYS.iter().all(|key| object.contains_key(*key)) {
        return Err(PLAN_INVALID);
    }
    let home = call.text("guard_home")?.to_owned();
    let config = call.text("config_path")?.to_owned();
    let text = |key: &str| object.get(key).and_then(Value::as_str);
    if text("schema") != Some(SCHEMA)
        || text("action") != Some(ACTION)
        || text("guard_home") != Some(home.as_str())
        || text("config_path") != Some(config.as_str())
        || text("operation_id").is_none()
        || text("verification_workspace").is_none()
    {
        return Err(CONTEXT_INVALID);
    }
    if !native_shape(object.get("native_runtime")) {
        return Err(PLAN_INVALID);
    }
    let files = checked_files(object.get("files"))?;
    let canonical = call.canonical(Path::new(&config))?;
    let (manifest, _) = Call::targets(Path::new(&home), &canonical);
    let changes: Vec<usize> = files
        .iter()
        .enumerate()
        .filter(|(_, item)| {
            item.get("path")
                .and_then(Value::as_str)
                .is_some_and(|path| Path::new(path) == manifest.as_path())
        })
        .map(|(index, _)| index)
        .collect();
    let [index] = changes.as_slice() else {
        return Err(PLAN_INVALID);
    };
    let index = *index;
    let mut args = Map::new();
    args.insert("operation_id".to_owned(), field(object, "operation_id"));
    args.insert("home".to_owned(), json!(home));
    args.insert("config".to_owned(), json!(config));
    args.insert("files".to_owned(), Value::Array(files.clone()));
    args.insert("change".to_owned(), files[index].clone());
    args.insert("native_runtime".to_owned(), field(object, "native_runtime"));
    args.insert(
        "verification_workspace".to_owned(),
        field(object, "verification_workspace"),
    );
    // Refuse normalization that silently changes a reviewed payload.
    if !python_equal(&Value::Object(payload(&args)?), value) || !files.iter().all(normalized) {
        return Err(PLAN_INVALID);
    }
    Ok((args, index))
}

fn field(object: &Map<String, Value>, key: &str) -> Value {
    object.get(key).cloned().unwrap_or(Value::Null)
}
