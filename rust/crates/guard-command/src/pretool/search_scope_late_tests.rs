use super::*;

fn spent() -> Option<Instant> {
    Some(Instant::now())
}

#[test]
fn only_a_refusal_from_a_stopped_walk_is_late() {
    let _ = take_search_ran_late();
    // The clock a walk before this proof read is not this proof's.
    assert!(out_of_time(spent()));
    assert!(!observe(|| false));
    assert!(!search_ran_late());
    assert!(observe(|| {
        let _ = out_of_time(spent());
        true
    }));
    assert!(!search_ran_late());
    assert!(!observe(|| !out_of_time(spent())));
    assert!(search_ran_late());
}

#[test]
fn a_late_search_is_kept_until_the_evaluation_ends() {
    let _ = take_search_ran_late();
    assert!(!observe(|| !out_of_time(spent())));
    // A second reading answered from memory reads no clock.
    assert!(!observe(|| false));
    assert!(take_search_ran_late());
    assert!(!take_search_ran_late());
}

#[test]
fn a_walk_without_a_clock_is_never_late() {
    let _ = take_search_ran_late();
    assert!(!out_of_time(None));
    assert!(!observe(|| out_of_time(None)));
    assert!(!search_ran_late());
}
