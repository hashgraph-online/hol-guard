use super::*;

#[test]
fn authorization_failure_explains_that_nothing_ran_outside_the_sandbox() {
    let failure = Failure::unauthorized();
    assert_eq!(failure.reason, "contained_run_authorization_failed");
    assert!(failure
        .message
        .contains("Any previously authorized host-side setup may already have completed"));
    assert!(failure
        .message
        .contains("no unapproved command ran outside the sandbox"));
}

#[test]
fn preparing_a_run_may_take_longer_than_a_hook_request_context() {
    let now = std::time::Instant::now();
    let sink = native_budget().deadline();
    assert!(sink >= now + Duration::from_secs(29));
    assert!(sink <= std::time::Instant::now() + Duration::from_secs(30));
    let hook = crate::request_context_op::Budget::bounded_milliseconds(NATIVE_BUDGET_MILLISECONDS);
    assert!(hook.deadline() <= std::time::Instant::now() + Duration::from_secs(9));
}
