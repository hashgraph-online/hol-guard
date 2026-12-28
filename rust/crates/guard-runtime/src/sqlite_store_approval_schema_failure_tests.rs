use super::*;

#[test]
fn malformed_retired_binding_is_preserved_quarantined_with_python_digest() {
    let mut connection = Connection::open_in_memory().unwrap();
    prerequisites(&connection);
    connection.execute(sql::APPROVAL_BASE, []).unwrap();
    request(&connection, "ready", "default", "pending", None);
    retired_table(&connection);
    retired(&connection, "ready", "default", Some("subject"));
    retired(&connection, "missing", "default", Some("subject"));
    // Original V1 regression input: exact historic BLOB must remain BLOB,
    // as the old Python migration does. It cannot become ready or text.
    connection
        .execute(
            "update guard_live_request_outbox set oauth_subject_hash=x'ff' where sequence=2",
            [],
        )
        .unwrap();
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    outbox(&transaction, NOW).unwrap();
    transaction.commit().unwrap();
    assert!(!table_exists(&connection, "guard_live_request_outbox").unwrap());
    assert!(marker(&connection, 25));
    let (payload,hash,subject,status,reason):(String,String,Vec<u8>,String,String)=connection.query_row(
        "select payload_json,payload_hash,oauth_subject_hash,binding_status,quarantine_reason
         from guard_review_outbox_events where local_request_id='missing'",[],
         |row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?))
    ).unwrap();
    assert_eq!(subject, [255]);
    assert_eq!(status, "quarantined");
    assert_eq!(reason, "retired_request_snapshot_missing");
    assert_eq!(
        hash,
        crate::guard_store_outbox_identity::payload_digest_text(
            &payload,
            [
                "default",
                "b'\\xff'",
                "workspace",
                "machine",
                "installation"
            ]
        )
    );
    let sequence_subject:Vec<u8>=connection.query_row(
        "select oauth_subject_hash from guard_review_outbox_request_sequences where local_request_id='missing'",[],|row|row.get(0)
    ).unwrap();
    assert_eq!(sequence_subject, [255]);
    assert!(query_one(
        &connection,
        "select * from guard_review_outbox_events where local_request_id='missing'",
        &[]
    )
    .is_err());
}

#[test]
fn overbudget_legacy_blob_or_snapshot_blob_aborts_without_losing_rows() {
    for case in [
        "snapshot-blob",
        "snapshot-infinity",
        "raw-limit",
        "repr-limit",
        "aggregate-limit",
    ] {
        let mut connection = Connection::open_in_memory().unwrap();
        prerequisites(&connection);
        connection.execute(sql::APPROVAL_BASE, []).unwrap();
        request(&connection, "ready", "default", "pending", None);
        retired_table(&connection);
        retired(&connection, "ready", "default", Some("subject"));
        match case {
            "snapshot-blob" => {
                // Python's json.dumps of selected snapshot BLOB raises TypeError:
                // neither implementation may silently substitute or send it.
                connection
                    .execute(
                        "update approval_requests set artifact_name=x'ff' where request_id='ready'",
                        [],
                    )
                    .unwrap();
            }
            "snapshot-infinity" => {
                // Historical malformed REAL Infinity could produce a
                // non-standard Python JSON token. The existing native
                // canonical serializer rejects it; explicitly retain old
                // bytes and refuse migration rather than produce a new digest.
                connection
                    .execute(
                        "update approval_requests set dedupe_count=1e999 where request_id='ready'",
                        [],
                    )
                    .unwrap();
            }
            "raw-limit" => {
                connection
                    .execute(
                        "update guard_live_request_outbox set oauth_subject_hash=zeroblob(4194305)",
                        [],
                    )
                    .unwrap();
            }
            "repr-limit" => {
                // Raw 1 MiB fits the input cap but expands to 4 MiB + 3.
                connection
                    .execute(
                        "update guard_live_request_outbox set oauth_subject_hash=zeroblob(1048576)",
                        [],
                    )
                    .unwrap();
            }
            "aggregate-limit" => {
                // Each value's escaped spelling fits 4 MiB, but 19 x 900000
                // exceeds the 16 MiB aggregate raw query allocation cap.
                for _ in 1..19 {
                    retired(&connection, "ready", "default", Some("subject"));
                }
                connection
                    .execute(
                        "update guard_live_request_outbox set oauth_subject_hash=zeroblob(900000)",
                        [],
                    )
                    .unwrap();
            }
            _ => unreachable!(),
        }
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        assert!(outbox(&transaction, NOW).is_err(), "{case}");
        transaction.rollback().unwrap();
        assert!(table_exists(&connection, "guard_live_request_outbox").unwrap());
        assert!(!table_exists(&connection, "guard_review_outbox_events").unwrap());
        assert!(!marker(&connection, 25));
    }
}

#[test]
fn v25_and_empty_digest_finalize_preserve_raw_legacy_blob_values() {
    let mut connection = Connection::open_in_memory().unwrap();
    prerequisites(&connection);
    connection.execute(sql::APPROVAL_BASE, []).unwrap();
    statements(&connection, sql::OUTBOX).unwrap();
    connection.execute_batch(
        "insert into guard_review_outbox_events(event_id,local_request_id,request_sequence,event_type,
           event_schema_version,payload_json,payload_hash,occurred_at,oauth_source,oauth_subject_hash,
           workspace_id,machine_id,machine_installation_id,binding_status,quarantine_reason)
         values ('legacy','missing',1,'review.request.snapshot_migrated',1,x'ff0027','stale','historical',
           'default',x'ff5c27000a','ws','mach','inst','quarantined','retired_request_snapshot_missing');"
    ).unwrap();
    let expected = crate::guard_store_outbox_identity::payload_digest_text(
        r#"b"\xff\x00'""#,
        ["default", r#"b"\xff\\'\x00\n""#, "ws", "mach", "inst"],
    );
    assert_eq!(
        expected,
        "f9970919f201214e689a577d43285e4c191e1ff8578765a39f1e47413671332b"
    );
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    outbox(&transaction, NOW).unwrap();
    transaction.commit().unwrap();
    let read = |connection: &Connection| {
        connection.query_row(
        "select payload_json,oauth_subject_hash,payload_hash,binding_status from guard_review_outbox_events",[],
        |row|Ok((row.get::<_,Vec<u8>>(0)?,row.get::<_,Vec<u8>>(1)?,row.get::<_,String>(2)?,row.get::<_,String>(3)?))
    ).unwrap()
    };
    assert_eq!(
        read(&connection),
        (
            vec![255, 0, 39],
            vec![255, 92, 39, 0, 10],
            expected.clone(),
            "quarantined".to_owned()
        )
    );
    connection
        .execute("update guard_review_outbox_events set payload_hash=''", [])
        .unwrap();
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    finalize(&transaction).unwrap();
    transaction.commit().unwrap();
    assert_eq!(
        read(&connection),
        (
            vec![255, 0, 39],
            vec![255, 92, 39, 0, 10],
            expected,
            "quarantined".to_owned()
        )
    );
    assert!(query_one(&connection, "select * from guard_review_outbox_events", &[]).is_err());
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

#[test]
fn historical_python_blob_oracle_matches_exact_payload_digest_and_sequence_bytes() {
    let mut connection = Connection::open_in_memory().unwrap();
    prerequisites(&connection);
    connection.execute(sql::APPROVAL_BASE, []).unwrap();
    retired_table(&connection);
    connection.execute_batch(
        "insert into guard_live_request_outbox(local_request_id,changed_at,oauth_source,oauth_subject_hash,
           workspace_id,machine_id,machine_installation_id,attempt_count)
         values ('missing','2026-12-01','default',x'ff5c27000a','ws','mach','inst',0);"
    ).unwrap();
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    outbox(&transaction, NOW).unwrap();
    transaction.commit().unwrap();
    let (payload,hash,subject,status,reason):(String,String,Vec<u8>,String,String)=connection.query_row(
        "select payload_json,payload_hash,oauth_subject_hash,binding_status,quarantine_reason
         from guard_review_outbox_events where local_request_id='missing'",[],
        |row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?))
    ).unwrap();
    assert_eq!(
        payload,
        r#"{"eventType":"review.request.snapshot_migrated","localRequestId":"missing","occurredAt":"2026-12-01","retiredSequence":1,"schema":"guard-cloud-review-event-v2"}"#
    );
    assert_eq!(
        hash,
        "7fcda5d08d53f18eadedc23843796a8d833a91cc4731b0b0a98a2714dc416861"
    );
    assert_eq!(subject, [255, 92, 39, 0, 10]);
    assert_eq!(status, "quarantined");
    assert_eq!(reason, "retired_request_snapshot_missing");
    let stored:Vec<u8>=connection.query_row(
        "select oauth_subject_hash from guard_review_outbox_request_sequences where local_request_id='missing'",[],|row|row.get(0)
    ).unwrap();
    assert_eq!(stored, subject);
}
