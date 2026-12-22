use super::*;

#[test]
fn planning_turn_disables_tools_and_never_replays_as_a_run() {
    let (dir, service, mut request) =
        fixture(r#"printf '%s\n' '{"type":"result","is_error":false,"result":"Draft ready"}'"#);
    let limits = RunLimits {
        budget_seconds: 60,
        deadline_ms: now_ms() + 60_000,
    };
    assert!(request.bounded_plan_receipt_key(limits).is_err());
    assert!(service
        .launch_bounded_plan(request.clone(), limits)
        .is_err());
    assert!(!dir.path().join("args.txt").exists());
    request.harness = "claude-code".into();
    let plan = request.bounded_plan_receipt_key(limits).unwrap();
    let ordinary = request.bounded_receipt_key(limits).unwrap();
    assert_ne!(plan, ordinary);
    let run = service
        .launch_bounded_plan(request.clone(), limits)
        .unwrap();
    let done = wait(&service, &run.id, |a| a.state == AgentState::Completed);
    assert!(!done.controls.message);
    let argv = fs::read_to_string(dir.path().join("args.txt")).unwrap();
    assert!(argv.ends_with("--tools\n\n--disable-slash-commands\n--strict-mcp-config\n--disallowedTools\nmcp__*\n--no-session-persistence\n"));
    assert!(!argv.contains(&request.task));
    assert!(service.launch_bounded(request.clone(), limits).is_err());
    assert!(service.launch_receipt(&ordinary).is_err());
    assert!(service.bounded_result_digest(&plan).is_ok());
    request.blocked = Some(Some(vec!["folder".into()]));
    assert!(request.bounded_plan_receipt_key(limits).is_err());
}

#[test]
fn completion_wins_a_late_stop_and_preserves_the_bound_result() {
    let (_dir, service, request) = fixture("");
    let limits = RunLimits {
        budget_seconds: 60,
        deadline_ms: now_ms() + 60_000,
    };
    let key = request.bounded_receipt_key(limits).unwrap();
    let run = service.launch_bounded(request, limits).unwrap();
    let completed = wait(&service, &run.id, |agent| {
        matches!(
            agent.state,
            AgentState::AwaitingInput | AgentState::Completed
        )
    });
    let digest = service.bounded_result_digest(&key).unwrap();
    assert_eq!(digest.len(), 64);
    assert_eq!(
        service.control_bounded(&key, false).unwrap().state,
        completed.state
    );
    assert_eq!(service.bounded_result_digest(&key).unwrap(), digest);
    let receipt = service.launch_receipt(&key).unwrap();
    service
        .registry
        .lock()
        .unwrap()
        .evict_inactive(&run.id)
        .unwrap();
    assert_eq!(service.launch_receipt(&key).unwrap(), receipt);
    assert_eq!(service.bounded_result_digest(&key).unwrap(), digest);
    assert_eq!(
        service.control_bounded(&key, false).unwrap().state,
        completed.state
    );
}

#[test]
fn peer_controls_are_scoped_and_terminal_retries_are_read_only() {
    for interrupt in [true, false] {
        let (_dir, service, request) = fixture("sleep 30");
        let limits = RunLimits {
            budget_seconds: 60,
            deadline_ms: now_ms() + 60_000,
        };
        let key = request.bounded_receipt_key(limits).unwrap();
        let run = service.launch_bounded(request.clone(), limits).unwrap();
        wait(&service, &run.id, |a| a.state == AgentState::Running);
        let wrong = request
            .bounded_receipt_key(RunLimits {
                budget_seconds: 1,
                ..limits
            })
            .unwrap();
        assert!(service.control_bounded(&wrong, interrupt).is_err());
        service.control_bounded(&key, interrupt).unwrap();
        let expected = if interrupt {
            AgentState::Interrupted
        } else {
            AgentState::Stopped
        };
        let settled = wait(&service, &run.id, |a| a.state == expected);
        assert!(!settled.controls.stop);
        assert_eq!(
            service.control_bounded(&key, false).unwrap().state,
            expected
        );
        assert_eq!(
            service.control_bounded(&key, interrupt).unwrap().state,
            expected
        );
        assert_eq!(wait(&service, &run.id, |_| true).revision, settled.revision);
        service
            .registry
            .lock()
            .unwrap()
            .evict_inactive(&run.id)
            .unwrap();
        let (receipt, live) = service.launch_observation(&key).unwrap().unwrap();
        assert!(!live);
        assert_eq!(service.control_bounded(&key, false).unwrap(), receipt);
        assert_eq!(receipt.state, expected);
        assert!(service.launch_observation(&wrong).is_err());
        assert!(service.launch_bounded(request, limits).is_err());
    }
}

#[test]
fn attention_can_be_stopped_only_while_the_bounded_worker_is_live() {
    for active in [false, true] {
        let denial = r#"printf '%s\n' '{"type":"result","is_error":false,"session_id":"session","permission_denials":[{"tool_name":"Read"}]}'"#;
        let body = format!("{denial}\n{}", if active { "sleep 30" } else { "" });
        let (_dir, service, mut request) = fixture(&body);
        request.harness = "claude-code".into();
        let limits = RunLimits {
            budget_seconds: 60,
            deadline_ms: now_ms() + 60_000,
        };
        let key = request.bounded_receipt_key(limits).unwrap();
        let run = service.launch_bounded(request, limits).unwrap();
        let before = wait(&service, &run.id, |a| {
            a.state == AgentState::NeedsAttention && a.pid.is_some() == active
        });
        assert_eq!(before.controls.stop, active);
        let (observed, live) = service.launch_observation(&key).unwrap().unwrap();
        assert_eq!(live, active);
        assert_eq!(observed.state, AgentState::NeedsAttention);
        let count = service.events(&run.id).unwrap().len();
        let receipt = service.control_bounded(&key, false).unwrap();
        if active {
            assert_eq!(receipt.state, AgentState::Stopping);
            wait(&service, &run.id, |a| a.state == AgentState::Stopped);
        } else {
            assert_eq!(receipt.state, AgentState::NeedsAttention);
            assert_eq!(wait(&service, &run.id, |_| true).revision, before.revision);
            assert_eq!(service.events(&run.id).unwrap().len(), count);
        }
    }
}

#[test]
fn a_standalone_launch_cannot_receive_peer_controls() {
    let (_dir, service, request) = fixture("sleep 30");
    let key = request.receipt_key().unwrap();
    service.launch(request).unwrap();
    assert!(service.control_bounded(&key, false).is_err());
    assert_ne!(
        service.launch_receipt(&key).unwrap().unwrap().state,
        AgentState::Stopped
    );
    service.shutdown();
}
