//! Once the local executor commits a dispatch key, a retry may only look up
//! that key. Neither the browser nor an incoming package supplies a receipt.
use super::*;
use guard_swarm::{AgentState, LaunchKey, LaunchReceipt};

type Answer = (u16, Value);

fn conflict() -> Answer {
    (409, json!({"error":"work_dispatch_conflict"}))
}

fn locked() -> Result<std::sync::MutexGuard<'static, ()>, Answer> {
    NETWORK_STATE_LOCK.lock().map_err(|_| conflict())
}

fn find(state: &State, id: &str) -> Result<usize, Answer> {
    state
        .work
        .iter()
        .position(|work| work.request.work_id == id)
        .ok_or_else(|| (404, json!({"error":"not_found"})))
}

fn binding(work: &WorkRecord) -> Result<(&LaunchKey, &str, &str), Answer> {
    let key = work.dispatch_key.as_ref().ok_or_else(conflict)?;
    let grant = work
        .approval_digest
        .as_deref()
        .filter(|d| is_digest(d))
        .ok_or_else(conflict)?;
    let handoff = work
        .handoff_digest
        .as_deref()
        .filter(|d| is_digest(d))
        .ok_or_else(conflict)?;
    if work.origin.is_none()
        || work.approved_effect.as_deref() != Some(launch::effect(work, key)?.as_str())
    {
        return Err(conflict());
    }
    Ok((key, grant, handoff))
}

// Persist the one-shot handoff before invoking the managed executor.
// The journal revision fences a cancellation from a second process.
fn reserve_checked(
    home: &Path,
    id: &str,
    key: LaunchKey,
    effect: &str,
    grant: &str,
    handoff: &str,
    current: impl FnOnce(&State, &Origin) -> bool,
) -> Result<(), Answer> {
    let _lock = locked()?;
    let mut state = load(home);
    let index = find(&state, id)?;
    if !current(
        &state,
        state.work[index].origin.as_ref().ok_or_else(conflict)?,
    ) || !is_digest(grant)
        || !is_digest(handoff)
        || state.work.iter().any(|w| {
            w.dispatch_key.as_ref() == Some(&key)
                || w.executor.as_ref().and_then(|e| e.launch_key.as_ref()) == Some(&key)
                || w.handoff_digest.as_deref() == Some(handoff)
                || w.approval_digest.as_deref() == Some(grant)
        })
    {
        return Err(conflict());
    }
    let work = &mut state.work[index];
    if work.origin.is_none()
        || work.state != "awaiting_approval"
        || work.control.is_some()
        || work.executor.is_some()
        || work.dispatch_key.is_some()
        || launch::effect(work, &key)? != effect
        || !chrono::DateTime::parse_from_rfc3339(&work.request.deadline_at)
            .is_ok_and(|d| d > chrono::Utc::now())
    {
        return Err(conflict());
    }
    work.dispatch_key = Some(key);
    work.approved_effect = Some(effect.to_owned());
    work.approval_digest = Some(grant.to_owned());
    work.handoff_digest = Some(handoff.to_owned());
    work.state = "dispatching".into();
    work.updated_at = now();
    save(home, &state).map_err(|error| (503, json!({"error":error})))
}

// Only the caller that reserved this exact key may report a definite
// pre-start refusal. Retain every one-use digest even when nothing ran.
fn refused_before_start(home: &Path, id: &str, key: &LaunchKey) -> Result<Answer, Answer> {
    let _lock = locked()?;
    let mut state = load(home);
    let index = find(&state, id)?;
    let work = &mut state.work[index];
    if work.state != "dispatching" || work.executor.is_some() || binding(work)?.0 != key {
        return Err(conflict());
    }
    work.control = None;
    work.state = "failed".into();
    work.updated_at = now();
    let answer = controls::view(work);
    save(home, &state).map_err(|error| (503, json!({"error":error})))?;
    Ok(answer)
}

pub(super) fn recover(
    home: &Path,
    id: &str,
    read: impl FnOnce(&LaunchKey) -> Result<LaunchReceipt, Answer>,
) -> Result<Answer, Answer> {
    let (key, grant, handoff) = {
        let _lock = locked()?;
        let state = load(home);
        let work = &state.work[find(&state, id)?];
        let (key, grant, handoff) = binding(work)?;
        if work.executor.is_some() {
            return Ok(controls::view(work));
        }
        if work.state != "dispatching" {
            return Err(conflict());
        }
        (key.clone(), grant.to_owned(), handoff.to_owned())
    };
    let receipt = read(&key)?;
    if !is_digest(&receipt.run_digest) {
        return Err(conflict());
    }
    let _lock = locked()?;
    let mut state = load(home);
    let index = find(&state, id)?;
    let work = &state.work[index];
    if binding(work)? != (&key, grant.as_str(), handoff.as_str()) {
        return Err(conflict());
    }
    let body = json!({"launch_key":key,"run_digest":receipt.run_digest,"effect_digest":work.approved_effect});
    if let Some(existing) = &work.executor {
        return existing
            .same_run(&body)
            .then(|| controls::view(work))
            .ok_or_else(conflict);
    }
    if work.state != "dispatching"
        || state
            .work
            .iter()
            .any(|item| item.executor.as_ref().is_some_and(|e| e.same_run(&body)))
    {
        return Err(conflict());
    }
    let work = &mut state.work[index];
    // A stop/cancel can arrive during lookup. Preserve its pending receipt.
    // A completed process still needs a separately bound result.
    work.state = match receipt.state {
        AgentState::Running
        | AgentState::AwaitingInput
        | AgentState::NeedsAttention
        | AgentState::Completed => "running",
        AgentState::Failed => {
            work.control = None;
            "failed"
        }
        AgentState::Stopped => controls::stopped(work),
        _ => return Err((503, json!({"error":"work_launch_unconfirmed"}))),
    }
    .into();
    work.executor = Some(Executor::from_start(&body).ok_or_else(conflict)?);
    work.updated_at = now();
    let answer = controls::view(work);
    save(home, &state).map_err(|error| (503, json!({"error":error})))?;
    Ok(answer)
}

#[cfg(test)]
mod tests;

pub(crate) mod host;
mod sync;
pub(crate) use sync::{needs_sync, sync_work};
