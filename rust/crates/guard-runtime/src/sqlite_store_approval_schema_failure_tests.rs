use super::*;

#[test]
fn malformed_retired_binding_refuses_and_rolls_back_the_entire_domain() {
    let mut connection = Connection::open_in_memory().unwrap();
    prerequisites(&connection);
    connection.execute(sql::APPROVAL_BASE, []).unwrap();
    request(&connection, "ready", "default", "pending", None);
    retired_table(&connection);
    retired(&connection, "ready", "default", Some("subject"));
    retired(&connection, "missing", "default", Some("subject"));
    // Preserve arbitrary malformed stored bytes rather than digest a guessed
    // string and mark them delivered. The whole migration remains retryable.
    connection
        .execute(
            "update guard_live_request_outbox set oauth_subject_hash=x'ff' where sequence=2",
            [],
        )
        .unwrap();
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    assert!(outbox(&transaction, NOW).is_err());
    transaction.rollback().unwrap();
    assert!(table_exists(&connection, "guard_live_request_outbox").unwrap());
    assert!(!table_exists(&connection, "guard_review_outbox_events").unwrap());
    assert!(!marker(&connection, 25));
    assert_eq!(
        connection
            .query_row("select count(*) from sync_state", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        connection
            .query_row(
                "select typeof(oauth_subject_hash) from guard_live_request_outbox where sequence=2",
                [],
                |row| row.get::<_, String>(0)
            )
            .unwrap(),
        "blob"
    );
    connection
        .execute(
            "update guard_live_request_outbox set oauth_subject_hash='subject' where sequence=2",
            [],
        )
        .unwrap();
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    outbox(&transaction, NOW).unwrap();
    transaction.commit().unwrap();
    assert!(marker(&connection, 25));
    assert_eq!(
        connection
            .query_row(
                "select count(*) from guard_review_outbox_events",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
}

#[test]
fn later_constraint_failure_reverts_earlier_retired_event_and_sequence() {
    let mut connection = Connection::open_in_memory().unwrap();
    prerequisites(&connection);
    connection.execute(sql::APPROVAL_BASE, []).unwrap();
    retired_table(&connection);
    retired(&connection, "missing-first", "default", Some("subject"));
    retired(&connection, "missing-invalid", "default", Some("subject"));
    // Force a real late SQL constraint failure after the first event and
    // sequence have been inserted, using an inert trigger on the second row.
    statements(&connection, sql::OUTBOX).unwrap();
    connection.execute_batch(
        "create trigger fixture_reject_second before insert on guard_review_outbox_request_sequences
         when new.local_request_id='missing-invalid' begin select raise(abort,'fixture failure'); end;"
    ).unwrap();
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    assert!(outbox(&transaction, NOW).is_err());
    transaction.rollback().unwrap();
    assert_eq!(
        connection
            .query_row(
                "select count(*) from guard_review_outbox_events",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    assert_eq!(
        connection
            .query_row(
                "select count(*) from guard_review_outbox_request_sequences",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    assert_eq!(
        crate::guard_store_op::outbox_generation(&connection).unwrap(),
        0
    );
    assert!(table_exists(&connection, "guard_live_request_outbox").unwrap());
    assert!(!marker(&connection, 25));
    connection
        .execute_batch("drop trigger fixture_reject_second")
        .unwrap();
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    outbox(&transaction, NOW).unwrap();
    transaction.commit().unwrap();
    assert_eq!(
        connection
            .query_row(
                "select count(*) from guard_review_outbox_events",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
}

#[test]
fn malformed_wake_generation_refuses_before_trigger_mutation() {
    for (literal, kind) in [
        ("'not-a-number'", "text"),
        ("1.5", "real"),
        ("-1", "integer"),
    ] {
        let mut connection = Connection::open_in_memory().unwrap();
        prerequisites(&connection);
        connection.execute(sql::APPROVAL_BASE, []).unwrap();
        connection
            .execute_batch(&format!(
                "create table guard_review_outbox_wake_state(
                singleton integer primary key check(singleton=1),generation integer not null);
             insert into guard_review_outbox_wake_state values(1,{literal});"
            ))
            .unwrap();
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        assert!(preflight(&transaction).is_err());
        assert!(outbox(&transaction, NOW).is_err());
        transaction.rollback().unwrap();
        assert!(!marker(&connection, 25));
        assert!(!table_exists(&connection, "guard_review_outbox_events").unwrap());
        let preserved: (String, String) = connection
            .query_row(
                "select typeof(generation),quote(generation) from guard_review_outbox_wake_state",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(preserved, (kind.to_owned(), literal.to_owned()));
    }
}

#[test]
fn overflowing_wake_trigger_rolls_back_reopen_and_event_allocation() {
    let mut connection = Connection::open_in_memory().unwrap();
    prerequisites(&connection);
    connection.execute(sql::APPROVAL_BASE, []).unwrap();
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    outbox(&transaction, NOW).unwrap();
    transaction.commit().unwrap();
    request(
        &connection,
        "timeout",
        "default",
        "expired",
        Some("Expired after waiting for review."),
    );
    connection
        .execute(
            "update guard_review_outbox_wake_state set generation=?",
            [i64::MAX],
        )
        .unwrap();
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    reopen_wait_timeout(&transaction).unwrap();
    assert!(finalize(&transaction).is_err());
    transaction.rollback().unwrap();
    let row = query_one(
        &connection,
        "select status,reason from approval_requests where request_id='timeout'",
        &[],
    )
    .unwrap()
    .unwrap();
    assert_eq!(row["status"], "expired");
    assert_eq!(row["reason"], "Expired after waiting for review.");
    assert_eq!(
        connection
            .query_row(
                "select count(*) from guard_review_outbox_events",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    assert_eq!(
        crate::guard_store_op::outbox_generation(&connection).unwrap(),
        i64::MAX
    );
}

#[test]
fn missing_wake_table_or_row_retains_original_zero_semantics() {
    let mut connection = Connection::open_in_memory().unwrap();
    prerequisites(&connection);
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    preflight(&transaction).unwrap();
    assert_eq!(
        crate::guard_store_op::outbox_generation(&transaction).unwrap(),
        0
    );
    base(&transaction).unwrap();
    outbox(&transaction, NOW).unwrap();
    transaction
        .execute("delete from guard_review_outbox_wake_state", [])
        .unwrap();
    preflight(&transaction).unwrap();
    assert_eq!(finalize(&transaction).unwrap(), 0);
    transaction.commit().unwrap();
}
