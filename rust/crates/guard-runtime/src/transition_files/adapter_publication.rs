//! Publish adapter file changes against their captured generation.

use serde_json::{json, Map, Value};

use super::{changes_file, checked, compare, settle, write, Ask, Fault, Step, MAX_FILES};
use crate::runner_authority_op::ERR_INVALID;

pub(crate) struct AdapterPublication {
    pub(crate) answer: Value,
    /// An in-process caller can retry only if no mutation could have run.
    pub(crate) pre_write_refusal: bool,
}

/// `PreparedHarnessInstall.publish`. Keep the refusal proof out of the wire
/// response used by existing transition clients.
pub(crate) fn publish_request(
    args: &Map<String, Value>,
) -> Result<AdapterPublication, &'static str> {
    let ask = Ask::parse(args)?;
    let files = args
        .get("files")
        .and_then(Value::as_array)
        .filter(|files| files.len() <= MAX_FILES)
        .ok_or(ERR_INVALID)?;
    let flag = |key: &str| args.get(key).and_then(Value::as_bool).unwrap_or(false);
    let mut mutation_attempted = false;
    let answer = publish(
        files,
        flag("removals"),
        flag("rollback").then(|| flag("ordered")),
        &ask,
        &mut mutation_attempted,
    );
    Ok(AdapterPublication {
        pre_write_refusal: answer.get("error").is_some() && !mutation_attempted,
        answer,
    })
}

fn plan_invalid(files: &[Value], removals: bool) -> bool {
    files.iter().any(|change| {
        let Some(change) = change.as_object() else {
            return true;
        };
        let removes = change.get("after").is_none_or(Value::is_null);
        change.get("kind").and_then(Value::as_str) != Some("binding")
            || (!removals && removes && change.get("before") != change.get("after"))
    })
}

fn write_one(
    change: &Value,
    from: &str,
    to: &str,
    ask: &Ask,
    mutation_attempted: &mut bool,
) -> Step<Vec<Value>> {
    #[cfg(test)]
    {
        let object = change
            .as_object()
            .ok_or(Fault::Transition("files_invalid"))?;
        super::faults::before_compare(&super::change_path(object)?)?;
    }
    compare(std::slice::from_ref(change), from, false, ask)?;
    let object = change
        .as_object()
        .ok_or(Fault::Transition("files_invalid"))?;
    // A mutation may have succeeded before a later write or fsync error.
    *mutation_attempted |= changes_file(object);
    write(object, to, ask)
}

fn publish(
    files: &[Value],
    removals: bool,
    // Whether to undo a failed publish and, if so, to stop at the first file
    // that cannot be put back because the earlier ones depend on it.
    rollback: Option<bool>,
    ask: &Ask,
    mutation_attempted: &mut bool,
) -> Value {
    if let Err(fault) = checked(files) {
        return settle(Err(fault));
    }
    if plan_invalid(files, removals) {
        return settle(Err(Fault::Transition("adapter_install_plan_invalid")));
    }
    if let Err(fault) = compare(files, "before", false, ask) {
        return settle(Err(fault));
    }
    let mut events = Vec::new();
    let mut written = Vec::new();
    let mut started = false;
    let forward = (|| -> Step<()> {
        for (index, change) in files.iter().enumerate() {
            started = false;
            let records = write_one(change, "before", "after", ask, &mut started);
            *mutation_attempted |= started;
            events.extend(records?);
            written.push(index);
            events.push(json!({ "written": index }));
        }
        compare(files, "after", false, ask)
    })();
    let Err(fault) = forward else {
        return json!({ "ok": true, "events": events });
    };
    let mut answer = json!({ "error": fault.to_json() });
    if let Some(ordered) = rollback {
        // The write that failed may already have replaced its file.
        let mut restore_fault = None;
        if let Some(file) = files.get(written.len()).filter(|_| started) {
            let file = std::slice::from_ref(file);
            match compare(file, "after", false, ask) {
                Ok(()) => written.push(written.len()),
                // Neither state is certain, so the earlier files stay too.
                Err(unknown) if ordered && compare(file, "before", false, ask).is_err() => {
                    restore_fault = Some(unknown);
                    written.clear();
                }
                Err(_) => {}
            }
        } else if ordered && !written.is_empty() {
            // A pre-write refusal did not mutate this file. Earlier writes
            // depend on it, so restore them only if it is still at before.
            // Matching after alone cannot prove that our writer owns it.
            if let Some(file) = files.get(written.len()) {
                if let Err(unknown) = compare(std::slice::from_ref(file), "before", false, ask) {
                    restore_fault = Some(unknown);
                    written.clear();
                }
            }
        }
        for index in written.into_iter().rev() {
            match write_one(&files[index], "after", "before", ask, mutation_attempted) {
                Ok(records) => events.extend(records),
                Err(failure) => {
                    restore_fault = Some(failure);
                    let file = std::slice::from_ref(&files[index]);
                    if ordered && compare(file, "before", false, ask).is_err() {
                        break;
                    }
                }
            }
        }
        if let Some(failure) = restore_fault {
            answer["restore_error"] = failure.to_json();
        }
    }
    answer["events"] = Value::Array(events);
    answer
}
