use super::*;

const SITE: &str = "https://shop.example.test";

fn scope(verb: Verb) -> CallScope {
    CallScope {
        verb,
        destination: None,
        origin: Some(SITE.to_owned()),
        arrived: Vec::new(),
    }
}

fn command(method: &str) -> CommandFacts {
    CommandFacts {
        method: method.to_owned(),
        site: None,
        url_bearing: false,
        destination: None,
        script_hashes: Vec::new(),
        params_digest: "ab".repeat(32),
        page_site: Some(SITE.to_owned()),
        input_release: false,
        error_page: false,
        moving: None,
    }
}

fn navigation(method: &str, url: &str) -> CommandFacts {
    CommandFacts {
        url_bearing: true,
        destination: Some(url.to_owned()),
        ..command(method)
    }
}

#[test]
fn opening_a_page_needs_no_call_and_acting_on_it_does() {
    for method in [
        "Target.setAutoAttach",
        "Page.enable",
        "Runtime.runIfWaitingForDebugger",
        "Emulation.setFocusEmulationEnabled",
        "Debugger.setSkipAllPauses",
        "Runtime.releaseObject",
    ] {
        assert!(is_setup(&command(method)), "{method}");
    }
    assert!(is_setup(&navigation("Target.createTarget", "about:blank")));
    for method in [
        "Runtime.evaluate",
        "Input.dispatchMouseEvent",
        "Page.captureScreenshot",
        "Network.getAllCookies",
        "DOM.setFileInputFiles",
        "Browser.close",
        "Browser.grantPermissions",
        "Page.addScriptToEvaluateOnNewDocument",
    ] {
        assert!(!is_setup(&command(method)), "{method}");
    }
    let mut no_address = navigation("Target.createTarget", "");
    no_address.destination = None;
    assert!(!is_setup(&no_address));
    assert!(!is_setup(&navigation("Page.navigate", SITE)));
}

#[test]
fn every_recorded_command_of_a_tool_belongs_to_its_call() {
    // The commands both pinned drivers sent for each tool, start-up commands left out.
    for (verb, methods) in [
        (
            Verb::Click,
            &[
                "Runtime.callFunctionOn",
                "DOM.describeNode",
                "DOM.resolveNode",
                "DOM.scrollIntoViewIfNeeded",
                "DOM.getContentQuads",
                "Input.dispatchMouseEvent",
            ][..],
        ),
        (
            Verb::Type,
            &[
                "Runtime.callFunctionOn",
                "Runtime.addBinding",
                "Runtime.evaluate",
                "DOM.describeNode",
                "DOM.resolveNode",
                "Input.insertText",
                "Input.dispatchKeyEvent",
            ],
        ),
        (
            Verb::Read,
            &["Accessibility.getFullAXTree", "Runtime.callFunctionOn"],
        ),
        (
            Verb::Screenshot,
            &[
                "Page.getLayoutMetrics",
                "Page.captureScreenshot",
                "Runtime.callFunctionOn",
            ],
        ),
        (
            Verb::Evaluate,
            &["Runtime.evaluate", "Runtime.callFunctionOn"],
        ),
        (Verb::Navigate, &["Target.closeTarget", "Page.reload"]),
    ] {
        for method in methods {
            assert!(covers(&scope(verb), &command(method)), "{verb:?} {method}");
        }
    }
}

#[test]
fn a_call_covers_nothing_of_another_kind() {
    for (verb, method) in [
        (Verb::Read, "Input.dispatchMouseEvent"),
        (Verb::Read, "Input.insertText"),
        (Verb::Screenshot, "Input.dispatchMouseEvent"),
        (Verb::Navigate, "Input.dispatchKeyEvent"),
        (Verb::Read, "Page.captureScreenshot"),
        (Verb::Click, "Network.getAllCookies"),
        (Verb::Click, "Network.setCookie"),
        (Verb::Click, "DOM.setFileInputFiles"),
        (Verb::Click, "Fetch.enable"),
        (Verb::Evaluate, "Browser.grantPermissions"),
        (Verb::Evaluate, "Extensions.loadUnpacked"),
        (Verb::Other, "Input.dispatchMouseEvent"),
        (Verb::Other, "Target.closeTarget"),
        (Verb::Navigate, "Browser.close"),
        (Verb::TabControl, "Browser.close"),
    ] {
        assert!(!covers(&scope(verb), &command(method)), "{verb:?} {method}");
    }
}

#[test]
fn input_stays_on_the_site_the_call_was_allowed_on() {
    let click = scope(Verb::Click);
    let mut press = command("Input.dispatchMouseEvent");
    assert!(covers(&click, &press));
    press.page_site = Some("https://elsewhere.example.test".to_owned());
    assert!(!covers(&click, &press));
    press.page_site = None;
    assert!(!covers(&click, &press));
    // The button goes up after the press moved the page.
    press.input_release = true;
    assert!(covers(&click, &press));
    press.input_release = false;
    let unknown_page = CallScope {
        origin: None,
        ..click
    };
    assert!(covers(&unknown_page, &press));
    let mut shot = command("Page.captureScreenshot");
    shot.page_site = Some("https://elsewhere.example.test".to_owned());
    assert!(!covers(&scope(Verb::Screenshot), &shot));
}

#[test]
fn a_navigation_goes_only_where_its_call_says() {
    let call = CallScope {
        destination: Some("https://shop.example.test/cart".to_owned()),
        ..scope(Verb::Navigate)
    };
    let there = navigation("Page.navigate", "https://shop.example.test/cart");
    assert!(covers(&call, &there));
    assert!(covers(
        &call,
        &navigation("Target.createTarget", "https://shop.example.test/cart")
    ));
    assert!(!covers(
        &call,
        &navigation("Page.navigate", "https://shop.example.test/pay")
    ));
    assert!(!covers(&scope(Verb::Navigate), &there));
    assert!(!covers(&scope(Verb::Evaluate), &there));
}

#[test]
fn a_destination_is_read_the_way_the_drivers_write_it() {
    for (call, command) in [
        ("https://docs.example.test", "https://docs.example.test/"),
        ("docs.example.test/a", "https://docs.example.test/a"),
        ("localhost:5173", "http://localhost:5173/"),
        (
            " https://docs.example.test/a ",
            "https://docs.example.test/a",
        ),
        (
            "https://Docs.example.test:443/a",
            "https://docs.example.test/a",
        ),
        (
            "https://docs.example.test/a b",
            "https://docs.example.test/a%20b",
        ),
        (
            "https://docs.example.test?q=1",
            "https://docs.example.test/?q=1",
        ),
        ("data:text/html,hi", "data:text/html,hi"),
    ] {
        assert!(same_destination(call, command), "{call} {command}");
    }
    for (call, command) in [
        ("https://docs.example.test/a", "http://docs.example.test/a"),
        ("https://docs.example.test/a", "https://docs.example.test/A"),
        (
            "https://docs.example.test/a",
            "https://docs.example.test/a?next=b",
        ),
        (
            "https://docs.example.test",
            "https://docs.example.test.evil.test/",
        ),
        (
            "https://docs.example.test/a",
            "https://someone@docs.example.test/a",
        ),
        ("data:text/html,hi", "data:text/html,ho"),
        ("", "https://docs.example.test/"),
    ] {
        assert!(!same_destination(call, command), "{call} {command}");
    }
}

#[test]
fn page_scripts_and_reads_stay_on_the_calls_pages() {
    let elsewhere = "https://elsewhere.example.test";
    for method in [
        "Runtime.evaluate",
        "Runtime.callFunctionOn",
        "Accessibility.getFullAXTree",
    ] {
        let mut ran = command(method);
        assert!(covers(&scope(Verb::Read), &ran), "{method}");
        ran.page_site = Some(elsewhere.to_owned());
        assert!(!covers(&scope(Verb::Read), &ran), "another page: {method}");
        ran.page_site = None;
        assert!(
            !covers(&scope(Verb::Read), &ran),
            "an unknown page: {method}"
        );
        let unknown_call = CallScope {
            origin: None,
            ..scope(Verb::Read)
        };
        assert!(
            covers(&unknown_call, &ran),
            "a call on no known page: {method}"
        );
    }
    let mut arrived = command("Runtime.evaluate");
    arrived.page_site = Some(elsewhere.to_owned());
    let navigate = CallScope {
        destination: Some("elsewhere.example.test/items".to_owned()),
        ..scope(Verb::Navigate)
    };
    assert!(covers(&navigate, &arrived));
}

#[test]
fn a_refused_move_leaves_an_error_page_the_call_may_read() {
    for method in [
        "Runtime.evaluate",
        "Runtime.callFunctionOn",
        "Accessibility.getFullAXTree",
    ] {
        let mut read = command(method);
        read.page_site = None;
        assert!(
            !covers(&scope(Verb::Click), &read),
            "unknown page: {method}"
        );
        read.error_page = true;
        assert!(covers(&scope(Verb::Click), &read), "error page: {method}");
    }
    let mut input = command("Input.dispatchMouseEvent");
    input.page_site = None;
    input.error_page = true;
    assert!(
        !covers(&scope(Verb::Click), &input),
        "input stays on the call's site"
    );
}

#[test]
fn a_script_for_new_documents_needs_a_call_in_flight() {
    let mut register = command("Page.addScriptToEvaluateOnNewDocument");
    assert!(!is_setup(&register));
    register.page_site = None;
    assert!(covers(&scope(Verb::Navigate), &register));
}

#[test]
fn a_page_on_its_way_belongs_to_the_call_when_both_ends_do() {
    let elsewhere = "https://elsewhere.example.test";
    let mut read = command("Runtime.callFunctionOn");
    read.page_site = None;
    let mut moving = |from: &str, to: &str| {
        read.moving = Some((from.to_owned(), to.to_owned()));
        read.clone()
    };
    let same_site = moving(SITE, SITE);
    let leaving = moving(SITE, elsewhere);
    let coming = moving(elsewhere, SITE);
    let click = scope(Verb::Click);
    assert!(covers(&click, &same_site));
    assert!(!covers(&click, &leaving));
    assert!(!covers(&click, &coming));
    let arrived = CallScope {
        arrived: vec![elsewhere.to_owned()],
        ..scope(Verb::Click)
    };
    assert!(covers(&arrived, &leaving));

    let mut input = command("Input.dispatchMouseEvent");
    input.page_site = None;
    input.moving = Some((SITE.to_owned(), SITE.to_owned()));
    assert!(!covers(&click, &input), "input waits for a known page");
}
