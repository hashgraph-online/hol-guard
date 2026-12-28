use super::*;

const SHOP: &str = "https://shop.example.test/guide";
const BANK: &str = "https://accounts.example-bank.test/";

fn call(step: DriverStep) -> DriverCall {
    DriverCall {
        server: "playwright".to_owned(),
        step,
        reports: true,
        page_written: false,
        shared_server: false,
    }
}

fn runs(pages: &mut DriverPages, step: DriverStep, page: Option<&str>) {
    let mut call = call(step);
    // Only the wheel is a look that names its page.
    call.reports &= call.step != DriverStep::Look;
    pages.starts(&call);
    pages.answered(&call, page);
}

fn opened() -> DriverPages {
    let mut pages = DriverPages::default();
    runs(&mut pages, DriverStep::Open(SHOP.to_owned()), Some(SHOP));
    pages
}

fn quiet(pages: &DriverPages, step: DriverStep) -> bool {
    pages.covers(&call(step))
}

#[test]
fn looking_is_quiet_once_the_driver_confirms_the_open() {
    assert!(!quiet(&DriverPages::default(), DriverStep::Look));
    let mut pages = DriverPages::default();
    let open = call(DriverStep::Open(SHOP.to_owned()));
    pages.starts(&open);
    assert!(!quiet(&pages, DriverStep::Look));
    pages.answered(&open, None);
    assert!(!quiet(&pages, DriverStep::Look));
    let pages = opened();
    for step in [DriverStep::Look, DriverStep::List, DriverStep::New] {
        assert!(quiet(&pages, step.clone()), "{step:?}");
    }
    assert!(quiet(&pages, DriverStep::Select(0)));
    assert!(!quiet(&pages, DriverStep::Select(1)));
    assert_eq!(pages.addresses(&call(DriverStep::Look)), [SHOP]);
}

#[test]
fn acts_and_opens_keep_their_own_answer() {
    let pages = opened();
    for step in [
        DriverStep::Other,
        DriverStep::Close,
        DriverStep::Still,
        DriverStep::Open(SHOP.to_owned()),
    ] {
        assert!(!quiet(&pages, step.clone()), "{step:?}");
    }
}

#[test]
fn an_open_that_lands_elsewhere_is_not_known() {
    let mut pages = DriverPages::default();
    runs(&mut pages, DriverStep::Open(SHOP.to_owned()), Some(BANK));
    assert!(!quiet(&pages, DriverStep::Look));
    assert!(!quiet(&pages, DriverStep::List));
    // Seeing the page the agent did not ask for does not make it the agent's.
    runs(&mut pages, DriverStep::Still, Some(BANK));
    runs(&mut pages, DriverStep::Still, Some(SHOP));
    assert!(!quiet(&pages, DriverStep::Look));
}

#[test]
fn an_act_puts_the_page_in_doubt_until_the_driver_names_it() {
    let mut pages = opened();
    runs(&mut pages, DriverStep::Other, None);
    assert!(!quiet(&pages, DriverStep::Look));
    runs(&mut pages, DriverStep::Still, Some(SHOP));
    assert!(quiet(&pages, DriverStep::Look));
    runs(&mut pages, DriverStep::Other, Some(BANK));
    assert!(!quiet(&pages, DriverStep::Look));
    assert!(!quiet(&pages, DriverStep::List));
}

#[test]
fn an_answer_without_the_drivers_own_report_names_no_page() {
    let mut pages = opened();
    runs(&mut pages, DriverStep::Other, None);
    let mut script = call(DriverStep::Still);
    script.reports = false;
    pages.answered(&script, Some(SHOP));
    assert!(!quiet(&pages, DriverStep::Look));
}

#[test]
fn another_tab_is_unknown_until_the_driver_names_its_page() {
    let mut pages = opened();
    runs(&mut pages, DriverStep::New, None);
    assert!(!quiet(&pages, DriverStep::Look));
    assert!(quiet(&pages, DriverStep::Select(0)));
    assert!(!quiet(&pages, DriverStep::Select(1)));
    runs(&mut pages, DriverStep::Select(0), None);
    assert!(!quiet(&pages, DriverStep::Look));
    runs(&mut pages, DriverStep::Still, Some(SHOP));
    assert!(quiet(&pages, DriverStep::Look));
}

#[test]
fn after_a_close_nobody_knows_the_tabs_that_are_left() {
    let mut pages = opened();
    runs(&mut pages, DriverStep::Close, None);
    assert!(!quiet(&pages, DriverStep::Look));
    runs(&mut pages, DriverStep::Open(SHOP.to_owned()), Some(SHOP));
    assert!(quiet(&pages, DriverStep::Look));
    assert!(!quiet(&pages, DriverStep::List));
}

#[test]
fn a_server_that_other_sessions_use_keeps_its_tabs_to_itself() {
    let pages = opened();
    for step in [DriverStep::List, DriverStep::New, DriverStep::Select(0)] {
        let mut shared = call(step.clone());
        shared.shared_server = true;
        assert!(!pages.covers(&shared), "{step:?}");
    }
}

#[test]
fn an_address_that_always_asks_opens_no_known_page() {
    for address in ["file:///etc/hosts", "https://name:word@shop.example.test/"] {
        let mut pages = DriverPages::default();
        let step = DriverStep::Open(address.to_owned());
        runs(&mut pages, step, Some(address));
        assert!(!quiet(&pages, DriverStep::Look), "{address}");
    }
}

#[test]
fn a_page_that_is_in_doubt_or_could_open_tabs_keeps_the_tab_list_asking() {
    let mut pages = opened();
    pages.starts(&call(DriverStep::Other));
    assert!(!quiet(&pages, DriverStep::Look), "the act is still running");
    pages.answered(&call(DriverStep::Other), Some(SHOP));
    assert!(quiet(&pages, DriverStep::Look));
    for step in [DriverStep::List, DriverStep::New, DriverStep::Select(0)] {
        assert!(!quiet(&pages, step.clone()), "{step:?}");
    }
}

#[test]
fn a_look_that_can_move_the_page_waits_for_the_drivers_report() {
    let mut pages = opened();
    let wheel = call(DriverStep::Look);
    pages.starts(&wheel);
    assert!(!quiet(&pages, DriverStep::Look));
    pages.answered(&wheel, Some(SHOP));
    assert!(quiet(&pages, DriverStep::Look));
    pages.starts(&wheel);
    pages.answered(&wheel, Some(BANK));
    assert!(!quiet(&pages, DriverStep::Look));
}

#[test]
fn a_step_on_the_tabs_counts_once_it_worked() {
    for step in [DriverStep::New, DriverStep::Select(0)] {
        let mut pages = opened();
        pages.starts(&call(step.clone()));
        for next in [DriverStep::Look, DriverStep::List, DriverStep::Select(0)] {
            assert!(!quiet(&pages, next.clone()), "{step:?}, then {next:?}");
        }
        pages.failed(&call(step.clone()));
        runs(&mut pages, DriverStep::Still, Some(SHOP));
        assert!(!quiet(&pages, DriverStep::Look), "{step:?} failed");
        runs(&mut pages, DriverStep::Open(SHOP.to_owned()), Some(SHOP));
        assert!(quiet(&pages, DriverStep::Look), "{step:?}: a new open");
        assert!(!quiet(&pages, DriverStep::List), "{step:?}");
    }
}

#[test]
fn a_block_on_the_page_in_front_does_not_hold_the_agent_there() {
    let pages = opened();
    for step in [DriverStep::Open(BANK.to_owned()), DriverStep::Close] {
        assert!(pages.addresses(&call(step.clone())).is_empty(), "{step:?}");
    }
    assert_eq!(pages.addresses(&call(DriverStep::Other)), [SHOP]);
}

#[test]
fn another_session_in_the_same_browser_ends_what_is_known() {
    let mut own = opened();
    own.moved_by_another_session();
    assert!(quiet(&own, DriverStep::Look), "this browser is not shared");
    let mut open = call(DriverStep::Open(SHOP.to_owned()));
    open.shared_server = true;
    let mut pages = DriverPages::default();
    pages.starts(&open);
    pages.answered(&open, Some(SHOP));
    assert!(quiet(&pages, DriverStep::Look));
    pages.moved_by_another_session();
    assert!(!quiet(&pages, DriverStep::Look));
}
