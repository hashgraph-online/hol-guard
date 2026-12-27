use serde_json::json;

use crate::targets::Tracker;

fn attached(tracker: &mut Tracker, session_id: &str, target_id: &str, url: &str) {
    tracker.observe(
        "Target.attachedToTarget",
        &json!({"sessionId": session_id, "targetInfo": {"targetId": target_id, "type": "page", "url": url}}),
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
