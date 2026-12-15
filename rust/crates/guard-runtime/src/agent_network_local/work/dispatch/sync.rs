//! The daemon can ask for reconciliation but cannot supply control verbs,
//! run IDs or evidence. Only the encrypted journal and live registry decide.
use super::*;

fn active(work: &WorkRecord) -> bool {
    work.dispatch_key.is_some()
        && (matches!(work.state.as_str(), "dispatching" | "running")
            || (work.state == "paused" && controls::pending(work).is_some()))
}

pub(crate) fn needs_sync(state: &State) -> bool {
    state.work.iter().any(active)
}

fn observe(
    work: &mut WorkRecord,
    receipt: LaunchReceipt,
    worker_live: bool,
    result: Option<String>,
) -> Result<bool, Answer> {
    let (key, _, _) = binding(work)?;
    let payload = json!({"launch_key":key,"effect_digest":work.approved_effect,"run_digest":receipt.run_digest});
    if !active(work)
        || !is_digest(&receipt.run_digest)
        || work
            .executor
            .as_ref()
            .is_some_and(|e| e.launch_key.as_ref() != Some(key) || !e.same_run(&payload))
    {
        return Err(conflict());
    }
    let prior = work.state.clone();
    let pending = controls::pending(work);
    match receipt.state {
        // Interrupt ends a single-turn process permanently. A subsequent
        // release of the paused work does not rewrite the executor receipt.
        AgentState::Interrupted
            if !worker_live
                && pending.as_ref().is_some_and(|p| {
                    matches!(p["action"].as_str(), Some("stop" | "cancel" | "expire"))
                }) =>
        {
            work.state = controls::stopped(work).into()
        }
        AgentState::Stopped => work.state = controls::stopped(work).into(),
        AgentState::Interrupted => controls::interrupted(work),
        AgentState::Failed | AgentState::NeedsAttention if !worker_live => {
            work.control = None;
            work.state = "failed".into();
        }
        AgentState::Completed | AgentState::AwaitingInput => {
            let digest = result
                .filter(|digest| is_digest(digest))
                .ok_or_else(conflict)?;
            work.result_digest = Some(digest);
            work.control = None;
            work.state = "completed".into();
        }
        AgentState::Running | AgentState::NeedsAttention if prior == "dispatching" => {
            work.state = "running".into()
        }
        _ => return Ok(false),
    }
    if work.executor.is_none() {
        work.executor = Some(Executor::from_start(&payload).ok_or_else(conflict)?);
    }
    let changed = prior != work.state || pending != controls::pending(work);
    if changed {
        work.updated_at = now();
    }
    Ok(changed)
}

pub(crate) fn sync_work(home: &Path, service: &guard_swarm::Service) -> Result<(), &'static str> {
    gate(home).map_err(|_| "swarm_network_disabled")?;
    let mut state = load(home);
    if state.recovery.required {
        return Err("network_recovery_required");
    }
    let mut changed = false;
    for work in state.work.iter_mut().filter(|w| active(w)) {
        let Ok((key, _, _)) = binding(work) else {
            continue;
        };
        let Ok(Some((mut receipt, mut live))) = service.launch_observation(key) else {
            continue;
        };
        if work.executor.as_ref().is_some_and(|e| {
            e.launch_key.as_ref() != Some(key)
                || !e.same_run(&json!({"run_digest":receipt.run_digest}))
        }) {
            continue;
        }
        if let Some(control) = controls::pending(work) {
            let interrupt = match control["action"].as_str() {
                Some("pause") => true,
                Some("cancel" | "expire" | "stop") => false,
                _ => continue,
            };
            gate(home).map_err(|_| "swarm_network_disabled")?;
            if service.control_bounded(key, interrupt).is_err() {
                continue;
            }
            let Ok(Some(current)) = service.launch_observation(key) else {
                continue;
            };
            (receipt, live) = current;
        }
        let result = if matches!(
            receipt.state,
            AgentState::Completed | AgentState::AwaitingInput
        ) {
            service.bounded_result_digest(key).ok()
        } else {
            None
        };
        changed |= observe(work, receipt, live, result).unwrap_or(false);
    }
    if changed {
        gate(home).map_err(|_| "swarm_network_disabled")?;
        save(home, &state)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_remains_pending_until_the_bound_worker_stops() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let id = "peer-stop";
        let (key, effect) = super::super::tests::proposal(home, id);
        reserve_checked(
            home,
            id,
            key,
            &effect,
            &"a".repeat(64),
            &"b".repeat(64),
            |_, _| true,
        )
        .unwrap();
        let mut wakes = 0;
        let mut cancel = || {
            update_work_with_wake(home, id, "cancel", &json!({}), |path| {
                // Other parallel tests may briefly own the process-wide lock.
                let start = std::time::Instant::now();
                while NETWORK_STATE_LOCK.try_lock().is_err() {
                    assert!(start.elapsed().as_secs() < 5, "wake held the journal lock");
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                let saved = load(path);
                assert_eq!(
                    controls::pending(&saved.work[0]).unwrap()["action"],
                    "cancel"
                );
                wakes += 1;
            })
        };
        let accepted = cancel();
        assert_eq!(accepted.0, 202);
        assert_eq!(cancel(), accepted);
        assert_eq!(wakes, 1);
        let mut state = load(home);
        assert!(needs_sync(&state));
        let work = &mut state.work[0];
        let receipt = |state| LaunchReceipt {
            run_digest: "d".repeat(64),
            state,
        };
        assert!(observe(work, receipt(AgentState::Running), true, None).unwrap());
        assert!(!observe(work, receipt(AgentState::Stopping), true, None).unwrap());
        assert!(controls::pending(work).is_some());
        let mut denied = work.clone();
        assert!(!observe(&mut denied, receipt(AgentState::NeedsAttention), true, None).unwrap());
        assert!(observe(
            &mut denied,
            receipt(AgentState::NeedsAttention),
            false,
            None
        )
        .unwrap());
        assert_eq!(denied.state, "failed");
        assert!(controls::pending(&denied).is_none());
        let mut interrupted = work.clone();
        assert!(observe(
            &mut interrupted,
            receipt(AgentState::Interrupted),
            false,
            None
        )
        .unwrap());
        assert_eq!(interrupted.state, "canceled");
        assert!(controls::pending(&interrupted).is_none());
        let mut forged = receipt(AgentState::Stopped);
        forged.run_digest = "e".repeat(64);
        assert!(observe(work, forged, false, None).is_err());
        assert!(observe(work, receipt(AgentState::Stopped), false, None).unwrap());
        assert_eq!(work.state, "canceled");
        assert!(controls::pending(work).is_none());
        assert!(!needs_sync(&state));
    }
}
