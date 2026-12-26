use serde_json::json;

use crate::caps::{TRACKED_FRAMES_PER_TARGET, TRACKED_TARGETS};
use crate::targets::{origin, Scope, Tracker};

fn session(id: &str) -> Scope<'_> {
    Scope {
        session_id: Some(id),
        ..Scope::default()
    }
}

fn attached(tracker: &mut Tracker, session_id: &str, target_id: &str, url: &str) {
    tracker.observe(
        "Target.attachedToTarget",
        &json!({"sessionId": session_id, "targetInfo": {"targetId": target_id, "type": "page", "url": url}}),
        None,
    );
}

fn navigated(tracker: &mut Tracker, session_id: Option<&str>, frame: serde_json::Value) {
    tracker.observe(
        "Page.frameNavigated",
        &json!({ "frame": frame }),
        session_id,
    );
}

#[test]
fn origins_are_scheme_host_and_a_non_default_port() {
    assert_eq!(
        origin("https://Shop.Example.com/basket?x#y").as_deref(),
        Some("https://shop.example.com")
    );
    assert_eq!(
        origin("http://shop.example.com:80/").as_deref(),
        Some("http://shop.example.com")
    );
    assert_eq!(
        origin("https://shop.example.com:8443").as_deref(),
        Some("https://shop.example.com:8443")
    );
    assert_eq!(
        origin("https://user:pw@shop.example.com/").as_deref(),
        Some("https://shop.example.com")
    );
    assert_eq!(
        origin("http://[::1]:5173/").as_deref(),
        Some("http://[::1]:5173")
    );
    for opaque in [
        "about:blank",
        "data:text/html,x",
        "file:///tmp/x",
        "chrome://settings",
        "https://",
        "https://h:x/",
    ] {
        assert_eq!(origin(opaque), None, "{opaque}");
    }
}

#[test]
fn a_url_a_browser_reads_differently_has_no_site() {
    // A browser ends the authority at `\`, drops tabs and line breaks, and decodes `%` escapes
    // in the host, so each of these could reach a host other than the one a plain reading names.
    for confusable in [
        "https://evil.example\\@shop.example.com/",
        "https://evil.example\\shop.example.com",
        "https://evil.exa\tmple@shop.example.com/",
        "https://evil.example\n@shop.example.com/",
        "https://shop%2eexample.com/",
        "https://user@evil%2eexample/",
    ] {
        assert_eq!(origin(confusable), None, "{confusable:?}");
    }
}

#[test]
fn a_flattened_session_follows_its_target_through_navigations() {
    let mut tracker = Tracker::for_browser();
    attached(&mut tracker, "S1", "T1", "https://docs.example.com/");
    assert_eq!(
        tracker.origin(session("S1")).as_deref(),
        Some("https://docs.example.com")
    );
    assert_eq!(
        tracker.origin(Scope::default()),
        None,
        "the browser socket has no page of its own"
    );
    tracker.observe(
        "Page.frameStartedNavigating",
        &json!({"frameId": "F1"}),
        Some("S1"),
    );
    assert_eq!(
        tracker.origin(session("S1")),
        None,
        "a navigation in flight has no site"
    );
    navigated(
        &mut tracker,
        Some("S1"),
        json!({"id": "F1", "url": "https://shop.example.com/basket"}),
    );
    assert_eq!(
        tracker.origin(session("S1")).as_deref(),
        Some("https://shop.example.com")
    );
    tracker.observe(
        "Target.detachedFromTarget",
        &json!({"sessionId": "S1"}),
        None,
    );
    assert_eq!(tracker.origin(session("S1")), None);
}

#[test]
fn a_refused_load_leaves_the_browsers_error_page() {
    let mut tracker = Tracker::for_browser();
    attached(&mut tracker, "S1", "T1", "https://docs.example.com/");
    assert!(!tracker.error_page(Some("S1")));
    navigated(
        &mut tracker,
        Some("S1"),
        json!({"id": "F1", "url": "chrome-error://chromewebdata/"}),
    );
    assert!(tracker.error_page(Some("S1")));
    assert_eq!(
        tracker.origin(session("S1")),
        None,
        "an error page has no site"
    );
    tracker.observe(
        "Page.frameStartedNavigating",
        &json!({"frameId": "F1"}),
        Some("S1"),
    );
    assert!(
        !tracker.error_page(Some("S1")),
        "a navigation may replace it"
    );
    navigated(
        &mut tracker,
        Some("S1"),
        json!({"id": "F1", "url": "https://shop.example.com/"}),
    );
    assert!(!tracker.error_page(Some("S1")));
    navigated(
        &mut tracker,
        Some("S1"),
        json!({"id": "F2", "parentId": "F1", "url": "chrome-error://chromewebdata/"}),
    );
    assert!(
        !tracker.error_page(Some("S1")),
        "only the main frame's page counts"
    );
    assert!(
        !tracker.error_page(Some("S2")),
        "an unknown session shows no page"
    );
}

#[test]
fn a_forwarded_navigation_clears_the_site_until_it_commits() {
    let mut tracker = Tracker::for_page("P1");
    navigated(
        &mut tracker,
        None,
        json!({"id": "F1", "url": "https://docs.example.com/"}),
    );
    tracker.note_navigation(None, None);
    assert_eq!(tracker.origin(Scope::default()), None);
    navigated(
        &mut tracker,
        None,
        json!({"id": "F1", "url": "https://docs.example.com/next"}),
    );
    assert_eq!(
        tracker.origin(Scope::default()).as_deref(),
        Some("https://docs.example.com")
    );
}

#[test]
fn child_frames_and_execution_contexts_have_their_own_origin() {
    let mut tracker = Tracker::for_page("P1");
    navigated(
        &mut tracker,
        None,
        json!({"id": "F1", "url": "https://shop.example.com/"}),
    );
    navigated(
        &mut tracker,
        None,
        json!({"id": "F2", "parentId": "F1", "url": "https://pay.example.net/widget"}),
    );
    tracker.observe(
        "Runtime.executionContextCreated",
        &json!({"context": {"id": 7, "auxData": {"frameId": "F2", "isDefault": true}}}),
        None,
    );
    let frame = Scope {
        frame_id: Some("F2"),
        ..Scope::default()
    };
    let context = Scope {
        context_id: Some(7),
        ..Scope::default()
    };
    assert_eq!(
        tracker.origin(frame).as_deref(),
        Some("https://pay.example.net")
    );
    assert_eq!(
        tracker.origin(context).as_deref(),
        Some("https://pay.example.net")
    );
    let main = Scope {
        frame_id: Some("F1"),
        ..Scope::default()
    };
    assert_eq!(
        tracker.origin(main).as_deref(),
        Some("https://shop.example.com")
    );
    for unknown in [
        Scope {
            frame_id: Some("F9"),
            ..Scope::default()
        },
        Scope {
            context_id: Some(9),
            ..Scope::default()
        },
    ] {
        assert_eq!(tracker.origin(unknown), None);
    }
    tracker.observe(
        "Page.frameRequestedNavigation",
        &json!({"frameId": "F2"}),
        None,
    );
    assert_eq!(tracker.origin(frame), None);
    tracker.observe("Page.frameDetached", &json!({"frameId": "F2"}), None);
    assert_eq!(tracker.origin(context), None);
}

#[test]
fn an_opaque_page_has_no_site() {
    let mut tracker = Tracker::for_page("P1");
    navigated(
        &mut tracker,
        None,
        json!({"id": "F1", "url": "about:blank"}),
    );
    assert_eq!(tracker.origin(Scope::default()), None);
}

#[test]
fn a_destroyed_target_drops_its_sessions() {
    let mut tracker = Tracker::for_browser();
    attached(&mut tracker, "S1", "T1", "https://docs.example.com/");
    tracker.observe("Target.targetDestroyed", &json!({"targetId": "T1"}), None);
    assert_eq!(tracker.origin(session("S1")), None);
}

#[test]
fn targets_and_frames_past_the_caps_have_no_site() {
    let mut tracker = Tracker::for_browser();
    for index in 0..TRACKED_TARGETS {
        attached(
            &mut tracker,
            &format!("S{index}"),
            &format!("T{index}"),
            "https://docs.example.com/",
        );
    }
    attached(
        &mut tracker,
        "late",
        "late-target",
        "https://docs.example.com/",
    );
    assert_eq!(tracker.origin(session("late")), None);
    assert!(tracker.origin(session("S0")).is_some());

    let mut tracker = Tracker::for_page("P1");
    navigated(
        &mut tracker,
        None,
        json!({"id": "main", "url": "https://shop.example.com/"}),
    );
    for index in 0..TRACKED_FRAMES_PER_TARGET {
        navigated(
            &mut tracker,
            None,
            json!({"id": format!("F{index}"), "parentId": "main", "url": "https://a.example.com/"}),
        );
    }
    navigated(
        &mut tracker,
        None,
        json!({"id": "extra", "parentId": "main", "url": "https://a.example.com/"}),
    );
    assert_eq!(
        tracker.origin(Scope {
            frame_id: Some("extra"),
            ..Scope::default()
        }),
        None
    );
    tracker.note_navigation(None, Some("extra"));
    navigated(
        &mut tracker,
        None,
        json!({"id": "extra", "parentId": "main", "url": "https://b.example.com/"}),
    );
    assert_eq!(
        tracker.origin(Scope::default()).as_deref(),
        Some("https://shop.example.com")
    );
}

#[test]
fn page_events_on_an_unknown_session_change_nothing() {
    let mut tracker = Tracker::for_page("P1");
    navigated(
        &mut tracker,
        None,
        json!({"id": "F1", "url": "https://docs.example.com/"}),
    );
    navigated(
        &mut tracker,
        Some("stranger"),
        json!({"id": "F1", "url": "https://other.example.com/"}),
    );
    assert_eq!(
        tracker.origin(Scope::default()).as_deref(),
        Some("https://docs.example.com")
    );
}

fn page_with_child() -> Tracker {
    let mut tracker = Tracker::for_page("P1");
    navigated(
        &mut tracker,
        None,
        json!({"id": "F1", "url": "https://docs.example.com/"}),
    );
    navigated(
        &mut tracker,
        None,
        json!({"id": "F2", "parentId": "F1", "url": "https://ads.example.net/"}),
    );
    for (id, frame) in [(1, "F1"), (2, "F2")] {
        tracker.observe(
            "Runtime.executionContextCreated",
            &json!({"context": {"id": id, "auxData": {"frameId": frame}}}),
            None,
        );
    }
    tracker
}

#[test]
fn a_frame_and_context_that_disagree_have_no_site() {
    let tracker = page_with_child();
    let both = |frame_id, context_id| Scope {
        frame_id: Some(frame_id),
        context_id: Some(context_id),
        ..Scope::default()
    };
    assert_eq!(
        tracker.origin(both("F2", 2)).as_deref(),
        Some("https://ads.example.net")
    );
    assert_eq!(
        tracker.origin(both("F1", 1)).as_deref(),
        Some("https://docs.example.com")
    );
    assert_eq!(tracker.origin(both("F1", 2)), None);
    assert_eq!(tracker.origin(both("F2", 1)), None);
    assert_eq!(tracker.origin(both("F1", 9)), None);
}

#[test]
fn a_child_frame_navigation_marks_only_that_frame() {
    let mut tracker = page_with_child();
    tracker.note_navigation(None, Some("F2"));
    let frame = |frame_id| Scope {
        frame_id: Some(frame_id),
        ..Scope::default()
    };
    assert_eq!(tracker.origin(frame("F2")), None);
    assert_eq!(
        tracker.origin(Scope::default()).as_deref(),
        Some("https://docs.example.com")
    );
    tracker.note_navigation(None, Some("F1"));
    assert_eq!(tracker.origin(Scope::default()), None);
}

#[test]
fn a_page_with_its_page_domain_off_has_no_site_until_a_main_frame_navigation() {
    let mut tracker = page_with_child();
    tracker.note_page_disabled(None);
    assert_eq!(tracker.origin(Scope::default()), None);
    navigated(
        &mut tracker,
        None,
        json!({"id": "F2", "parentId": "F1", "url": "https://ads.example.net/x"}),
    );
    assert_eq!(tracker.origin(Scope::default()), None);
    navigated(
        &mut tracker,
        None,
        json!({"id": "F1", "url": "https://shop.example.com/"}),
    );
    assert_eq!(
        tracker.origin(Scope::default()).as_deref(),
        Some("https://shop.example.com")
    );
}

#[test]
fn target_info_on_another_origin_clears_a_committed_site() {
    let mut tracker = Tracker::for_page("P1");
    navigated(
        &mut tracker,
        None,
        json!({"id": "F1", "url": "https://docs.example.com/"}),
    );
    let info = |url: &str| json!({"targetInfo": {"targetId": "P1", "type": "page", "url": url}});
    tracker.observe(
        "Target.targetInfoChanged",
        &info("https://docs.example.com/b"),
        None,
    );
    assert_eq!(
        tracker.origin(Scope::default()).as_deref(),
        Some("https://docs.example.com")
    );
    tracker.observe(
        "Target.targetInfoChanged",
        &info("https://shop.example.com/"),
        None,
    );
    assert_eq!(tracker.origin(Scope::default()), None);
}

#[test]
fn a_load_under_way_names_the_site_it_leaves_and_the_one_it_goes_to() {
    let shop = "https://shop.example.com";
    let page = |url: &str| json!({"id": "main", "url": url});
    let started = |tracker: &mut Tracker, params: serde_json::Value| {
        tracker.observe("Page.frameStartedNavigating", &params, Some("s"));
    };
    let mut tracker = Tracker::for_browser();
    attached(&mut tracker, "s", "t", "https://shop.example.com/");
    navigated(&mut tracker, Some("s"), page("https://shop.example.com/"));
    assert_eq!(tracker.moving(session("s")), None, "nothing is loading");

    let next = json!({"frameId": "main", "url": "https://shop.example.com/mug"});
    started(&mut tracker, next.clone());
    started(&mut tracker, next);
    assert_eq!(tracker.origin(session("s")), None);
    let both = Some((shop.to_owned(), shop.to_owned()));
    assert_eq!(tracker.moving(session("s")), both);

    started(
        &mut tracker,
        json!({"frameId": "main", "url": "https://other.example.com/"}),
    );
    assert_eq!(tracker.moving(session("s")), None, "two destinations");
    navigated(
        &mut tracker,
        Some("s"),
        page("https://shop.example.com/mug"),
    );
    assert_eq!(tracker.moving(session("s")), None, "committed");

    started(&mut tracker, json!({"frameId": "main"}));
    assert_eq!(tracker.moving(session("s")), None, "no address named");
    navigated(&mut tracker, Some("s"), page("https://shop.example.com/"));
    tracker.note_navigation(Some("s"), None);
    assert_eq!(tracker.moving(session("s")), None, "only the driver asked");
}

#[test]
fn the_page_a_person_is_called_to_is_never_a_guess() {
    let mut tracker = Tracker::for_browser();
    attached(&mut tracker, "S1", "T1", "https://docs.example.org/");
    let one = vec![Some("S1".to_owned())];
    assert_eq!(tracker.pages_to_show(Some("example.com")), one);
    attached(&mut tracker, "S2", "T2", "https://id.example.com/code");
    attached(&mut tracker, "S3", "T3", "https://notexample.com/");
    let two = vec![Some("S2".to_owned())];
    for site in ["example.com", "id.example.com", "https://id.example.com"] {
        assert_eq!(tracker.pages_to_show(Some(site)), two, "{site}");
    }
    assert!(tracker.pages_to_show(Some("example.net")).is_empty());
    assert!(tracker.pages_to_show(None).is_empty());
}
