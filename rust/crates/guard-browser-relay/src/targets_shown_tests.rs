use serde_json::json;

use crate::targets::Tracker;

fn attached(tracker: &mut Tracker, session_id: &str, target_id: &str, url: &str) {
    attached_as("page", tracker, session_id, target_id, url);
}

fn attached_as(kind: &str, tracker: &mut Tracker, session_id: &str, target_id: &str, url: &str) {
    tracker.observe(
        "Target.attachedToTarget",
        &json!({"sessionId": session_id, "targetInfo": {"targetId": target_id, "type": kind, "url": url}}),
        None,
    );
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

/// A driver may attach to the tab around a page and to its workers. None of them can answer what is
/// on screen, so a person's turn would wait for them until its time is up.
#[test]
fn only_what_can_show_a_page_is_asked_about_it() {
    let mut tracker = Tracker::for_browser();
    let shop = "https://shop.example.com/";
    for (at, kind) in [
        "tab",
        "service_worker",
        "shared_worker",
        "worker",
        "browser",
    ]
    .into_iter()
    .enumerate()
    {
        attached_as(
            kind,
            &mut tracker,
            &format!("S{at}"),
            &format!("T{at}"),
            shop,
        );
        assert!(tracker.page_sessions().is_empty(), "{kind}");
        assert!(tracker.pages_to_show(None).is_empty(), "{kind}");
    }
    attached(&mut tracker, "P1", "PAGE", shop);
    attached_as(
        "iframe",
        &mut tracker,
        "P2",
        "FRAME",
        "https://id.example.net/",
    );
    attached_as("a_later_kind", &mut tracker, "P3", "LATER", shop);
    let pages = ["P1", "P2", "P3"].map(|key| Some(key.to_owned()));
    assert_eq!(tracker.page_sessions(), pages);
}

#[test]
fn a_page_on_a_port_of_its_own_is_the_page_of_its_site() {
    let mut tracker = Tracker::for_browser();
    attached(&mut tracker, "P1", "SHOP", "https://shop.example.net/");
    attached(&mut tracker, "P2", "ID", "https://id.example.com:8443/");
    let shown = [Some("P2".to_owned())];
    assert_eq!(tracker.pages_to_show(Some("example.com")), shown);
    let origin = Some("https://id.example.com:8443");
    assert_eq!(tracker.pages_to_show(origin), shown);
    assert!(tracker.pages_to_show(Some("ample.com")).is_empty());
}
