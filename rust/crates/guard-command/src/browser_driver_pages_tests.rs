use super::*;

const SHOP: &str = "https://shop.example.test/guide";
const BANK: &str = "https://accounts.example-bank.test/";

fn call(step: DriverStep) -> DriverCall {
    DriverCall {
        server: "playwright".to_owned(),
        step,
        reports: true,
        shared_server: false,
    }
}

fn runs(pages: &mut DriverPages, step: DriverStep, page: Option<&str>) {
    let call = call(step);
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
