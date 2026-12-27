//! The comparison cap charges only rows the shared verdict actually compares.

use super::*;

fn many_findings() -> Value {
    Value::Array(vec![
        json!({"ecosystem": "npm", "package_name": "unrelated"});
        500
    ])
}

fn newer_proposals(connection: &Connection) {
    for index in 0..600 {
        proposal(
            connection,
            &format!("future-{index:05}"),
            "applied",
            if index % 2 == 0 { 10 } else { 11 },
            "",
        );
    }
}

fn unchanged_newer(connection: &Connection) {
    let unchanged: i64 = connection
        .query_row(
            "select count(*) from workspace_fix_proposals where proposal_id like 'future-%' \
             and state = 'applied' and verification_run_id is null and verified_at_ms is null",
            [],
            |row| row.get(0),
        )
        .expect("unchanged newer proposals");
    assert_eq!(unchanged, 600);
}

#[test]
fn skipped_proposals_do_not_exhaust_the_comparison_budget() {
    let connection = store();
    newer_proposals(&connection);
    for id in ["older", "same-snapshot", "null-time", "real-time"] {
        proposal(&connection, id, "applied", 1, "");
    }
    connection
        .execute_batch(
            "update workspace_fix_proposals set snapshot_digest = 'd1' where proposal_id = 'same-snapshot';
             update workspace_fix_proposals set applied_at_ms = null where proposal_id = 'null-time';
             update workspace_fix_proposals set applied_at_ms = 1.5 where proposal_id = 'real-time';",
        )
        .expect("synthetic skipped rows");
    assessed(&connection, "newer", 20, complete(), many_findings());
    // 600 * 500 is above the pair cap, but only the one older proposal
    // actually enters the existing verdict's finding comparison.
    assert_eq!(verify(&connection), Value::Bool(true));
    assert_eq!(
        state_of(&connection, "older"),
        ("verified_fixed".to_owned(), Some("newer".to_owned()))
    );
    unchanged_newer(&connection);
    for id in ["same-snapshot", "null-time", "real-time"] {
        assert_eq!(state_of(&connection, id), ("applied".to_owned(), None));
    }
}

#[test]
fn actual_pair_limit_still_refuses_without_partial_settlement() {
    for (older, expected) in [(524, true), (525, false)] {
        let connection = store();
        newer_proposals(&connection);
        for index in 0..older {
            proposal(&connection, &format!("old-{index:05}"), "applied", 1, "");
        }
        assessed(&connection, "newer", 20, complete(), many_findings());
        // 524 * 500 = 262,000 is within the 262,144 cap; one more row
        // exceeds it. Newer rows count toward the row/frame caps, not pairs.
        assert_eq!(verify(&connection), Value::Bool(expected));
        unchanged_newer(&connection);
        for index in 0..older {
            assert_eq!(
                state_of(&connection, &format!("old-{index:05}")),
                if expected {
                    ("verified_fixed".to_owned(), Some("newer".to_owned()))
                } else {
                    ("applied".to_owned(), None)
                }
            );
        }
    }
}

#[test]
fn malformed_skipped_row_still_defers_before_any_settlement() {
    let connection = store();
    proposal(&connection, "older", "applied", 1, "");
    proposal(&connection, "future", "applied", 11, "");
    connection
        .execute(
            "update workspace_fix_proposals set advisory_ids_json = 'not json' where proposal_id = 'future'",
            [],
        )
        .expect("invalid stored JSON");
    assessed(&connection, "newer", 20, complete(), many_findings());
    assert_eq!(verify(&connection), Value::Bool(false));
    for id in ["older", "future"] {
        assert_eq!(state_of(&connection, id), ("applied".to_owned(), None));
    }
}

#[test]
fn skipped_rows_still_count_toward_row_and_frame_caps() {
    let rows = store();
    for index in 0..4097 {
        proposal(&rows, &format!("future-{index:05}"), "applied", 11, "");
    }
    assessed(&rows, "newer", 20, complete(), json!([]));
    assert_eq!(verify(&rows), Value::Bool(false));
    assert_eq!(
        state_of(&rows, "future-00000"),
        ("applied".to_owned(), None)
    );

    let frame = store();
    let ids = vec!["x".repeat(1000); 16];
    for index in 0..300 {
        proposal(&frame, &format!("future-{index:05}"), "applied", 11, "");
    }
    frame
        .execute(
            "update workspace_fix_proposals set advisory_ids_json = ?1, rule_ids_json = ?1",
            [json!(ids).to_string()],
        )
        .expect("large skipped rows");
    proposal(&frame, "older", "applied", 1, "");
    assessed(&frame, "newer", 20, complete(), json!([]));
    assert_eq!(verify(&frame), Value::Bool(false));
    assert_eq!(state_of(&frame, "older"), ("applied".to_owned(), None));
    assert_eq!(
        state_of(&frame, "future-00299"),
        ("applied".to_owned(), None)
    );
}
