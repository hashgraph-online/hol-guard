use super::*;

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
        assert_eq!(
            service.control_bounded(&key, interrupt).unwrap().state,
            expected
        );
        assert_eq!(wait(&service, &run.id, |_| true).revision, settled.revision);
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
