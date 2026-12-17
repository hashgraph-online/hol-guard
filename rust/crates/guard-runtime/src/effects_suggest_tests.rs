use super::*;
use guard_egress_broker::audit::{refusal_event, Event, OPEN};
use guard_egress_broker::{Audit, Destination, FileAudit, Refusal};

fn log(home: &Path, events: &[Event]) {
    let audit = FileAudit::open(home).unwrap();
    for event in events {
        audit.record(event);
    }
}

fn held(session: &str, class: &'static str) -> Event {
    let destination = Destination::parse_authority("api.example.test:443").unwrap();
    Event {
        effect: Some(class),
        ..refusal_event(session, Refusal::HeldEffect, Some(&destination))
    }
}

fn unpinned(session: &str, host: &str) -> Event {
    let destination = Destination::parse_authority(&format!("{host}:443")).unwrap();
    refusal_event(session, Refusal::UnknownHost, Some(&destination))
}

#[test]
fn a_relaxable_class_held_again_and_again_proposes_a_notify_rule() {
    let home = tempfile::tempdir().unwrap();
    log(
        home.path(),
        &[
            held("s1", "mcp.tool.held"),
            held("s1", "mcp.tool.held"),
            held("s2", "mcp.tool.held"),
        ],
    );
    let report = suggest(home.path());
    assert_eq!(
        report["rules"],
        json!([{
            "class": "mcp.tool.held",
            "held": 3,
            "sessions": 2,
            "rule": {"id": "notify-mcp.tool.held", "classes": ["mcp.tool.held"], "outcome": "notify"},
        }])
    );
    let text = render(&report);
    assert!(text.contains("Guard changes nothing"));
    assert!(text.contains("\"outcome\":\"notify\""));
}

#[test]
fn a_class_that_may_not_relax_or_a_pattern_in_one_session_proposes_nothing() {
    let home = tempfile::tempdir().unwrap();
    log(
        home.path(),
        &[
            // A push class never relaxes, however often it is held.
            held("s1", "git.push.foreign-remote"),
            held("s2", "git.push.foreign-remote"),
            held("s3", "git.push.foreign-remote"),
            // One session alone is not a pattern.
            held("s1", "cloud.draft.held"),
            held("s1", "cloud.draft.held"),
            held("s1", "cloud.draft.held"),
            // Two sessions but too few times.
            held("s1", "cloud.update.held"),
            held("s2", "cloud.update.held"),
        ],
    );
    let report = suggest(home.path());
    assert_eq!(report["rules"], json!([]));
    assert_eq!(report["pins"], json!([]));
    assert!(render(&report).starts_with("Nothing to suggest"));
}

#[test]
fn a_host_refused_across_sessions_is_proposed_as_a_pin_by_its_digest_only() {
    let home = tempfile::tempdir().unwrap();
    let opening = Event {
        phase: Some(OPEN),
        ..unpinned("s1", "docs.example.test")
    };
    log(
        home.path(),
        &[
            opening,
            unpinned("s1", "docs.example.test"),
            unpinned("s2", "docs.example.test"),
            unpinned("s2", "docs.example.test"),
            unpinned("s3", "other.example.test"),
        ],
    );
    let report = suggest(home.path());
    let pins = report["pins"].as_array().unwrap();
    assert_eq!(pins.len(), 1);
    assert_eq!(pins[0]["refused"], 3);
    assert_eq!(pins[0]["sessions"], 2);
    let host = pins[0]["host"].as_str().unwrap();
    assert!(host.starts_with("unknown:"));
    let text = render(&report);
    assert!(!text.contains("docs.example.test"));
    assert!(text.contains(host));
}

#[test]
fn an_empty_log_proposes_nothing() {
    let home = tempfile::tempdir().unwrap();
    let report = suggest(home.path());
    assert_eq!(report["status"], "ok");
    assert_eq!(report["rules"], json!([]));
}
