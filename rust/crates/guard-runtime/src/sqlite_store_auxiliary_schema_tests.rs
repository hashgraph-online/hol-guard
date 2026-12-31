use super::*;
use crate::sqlite_store_receipt_schema::with_schema_transaction;

fn all(transaction: &Transaction<'_>) -> StoreResult<()> {
    resume_base(transaction)?;
    resume(transaction)?;
    evidence(transaction)?;
    mcp_requests(transaction)
}

fn run(connection: Connection) -> StoreResult<(Connection, ())> {
    with_schema_transaction(connection, all)
}

#[test]
fn fresh_auxiliary_objects_and_indexes_are_idempotent_without_markers() {
    let connection = Connection::open_in_memory().unwrap();
    let (connection, ()) = run(connection).unwrap();
    let expected = [
        "guard_request_resumes",
        "guard_continuation_claims",
        "guard_continuation_effects",
        "guard_evidence",
        "mcp_policy_requests",
    ];
    for name in expected {
        assert!(connection
            .prepare("select 1 from sqlite_schema where type='table' and name=?")
            .unwrap()
            .exists([name])
            .unwrap());
    }
    let index_count:i64=connection.query_row(
        "select count(*) from sqlite_schema where name like 'idx_evidence_%' or name like 'idx_mcp_policy_requests_%'",
        [],|row|row.get(0)
    ).unwrap();
    assert_eq!(index_count, 11);
    assert!(!connection
        .prepare("select 1 from sqlite_schema where name='schema_migrations'")
        .unwrap()
        .exists([])
        .unwrap());
    let changes = connection.total_changes();
    let (connection, ()) = run(connection).unwrap();
    assert_eq!(connection.total_changes(), changes);
}

#[test]
fn historical_resume_claim_and_evidence_repairs_preserve_exact_rows() {
    let connection = Connection::open_in_memory().unwrap();
    connection.execute_batch(
        "create table guard_request_resumes (
          request_id text primary key, operation_id text, harness text not null,
          resolution_action text, strategy text not null, supported integer not null default 0,
          status text not null, thread_id text, reason text, message text,last_error text,
          attempt_count integer not null default 0,created_at text not null,updated_at text not null,
          last_attempt_at text,sent_at text);
         insert into guard_request_resumes values('request','operation','codex','review','strategy',1,
             'pending','thread','historic','message','old-error',3,'created','updated','attempted',null);
         create table guard_continuation_claims (
          request_id text not null,offer_hash text not null,action text not null,state text not null,
          claimed_at text not null,evidence_id text,primary key(request_id,offer_hash,action));
         insert into guard_continuation_claims values('request','offer','action','claimed','claimed-at','proof');"
    ).unwrap();
    let old_evidence = EVIDENCE_BASE.replace("      action_identity text,\n", "");
    connection.execute(&old_evidence, []).unwrap();
    connection.execute(
        "insert into guard_evidence(evidence_id,action_id,request_id,summary,details_json,confidence,created_at)
         values('evidence','action','request','synthetic','{ \"historic\": true }',0.5,'created')",[]
    ).unwrap();
    let (connection, ()) = run(connection).unwrap();
    let resumed: (String, String, i64, Option<String>, String) = connection
        .query_row(
            "select status,reason,attempt_count,continuation_offer_hash,continuation_evidence_json
         from guard_request_resumes where request_id='request'",
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(
        resumed,
        (
            "pending".to_owned(),
            "historic".to_owned(),
            3,
            None,
            "[]".to_owned()
        )
    );
    let claim: (String, String, Option<String>, Option<String>, String) = connection
        .query_row(
            "select state,claimed_at,lease_expires_at,claim_id,evidence_id
         from guard_continuation_claims where request_id='request'",
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(
        claim,
        (
            "claimed".to_owned(),
            "claimed-at".to_owned(),
            None,
            None,
            "proof".to_owned()
        )
    );
    let evidence:(String,String,f64,Option<String>)=connection.query_row(
        "select summary,details_json,confidence,action_identity from guard_evidence where evidence_id='evidence'",[],
        |row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)),
    ).unwrap();
    assert_eq!(
        evidence,
        (
            "synthetic".to_owned(),
            "{ \"historic\": true }".to_owned(),
            0.5,
            None
        )
    );
    connection
        .execute(
            "update guard_evidence set action_identity='existing-identity'",
            [],
        )
        .unwrap();
    connection
        .execute_batch("drop index idx_evidence_identity_created")
        .unwrap();
    let (connection, ()) = run(connection).unwrap();
    assert!(connection
        .prepare("select 1 from sqlite_schema where name='idx_evidence_identity_created'")
        .unwrap()
        .exists([])
        .unwrap());
    assert_eq!(
        connection
            .query_row("select action_identity from guard_evidence", [], |row| {
                row.get::<_, String>(0)
            })
            .unwrap(),
        "existing-identity"
    );
}

#[test]
fn existing_mcp_requests_and_idempotency_constraint_unchanged() {
    let connection = Connection::open_in_memory().unwrap();
    let (connection, ()) = run(connection).unwrap();
    connection.execute_batch(
        "insert into mcp_policy_requests(request_id,idempotency_key_hash,status,policy_document_id,
           policy_document_digest,expected_current_digest,expected_policy_generation,mode,canonical_policy_yaml,
           plan_json,created_at,expires_at,resolved_at,result_json,failure_code)
         values('pending','hash-p','pending','document','digest','prior-digest',7,'merge',
                'synthetic: true','{ \"plan\": 1 }','created','expires',null,null,null),
               ('terminal','hash-t','applied','document','digest','other-digest',8,'replace',
                'synthetic: true','{ \"plan\": 2 }','created','expires','resolved','{ \"result\": 1 }',null);"
    ).unwrap();
    let snapshot = |c: &Connection| {
        c.prepare(
        "select request_id,status,expected_current_digest,expected_policy_generation,canonical_policy_yaml,
         plan_json,resolved_at,result_json from mcp_policy_requests order by request_id"
    ).unwrap().query_map([],|row|Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?,
        row.get::<_,String>(2)?,row.get::<_,i64>(3)?,row.get::<_,String>(4)?,
        row.get::<_,String>(5)?,row.get::<_,Option<String>>(6)?,row.get::<_,Option<String>>(7)?)))
        .unwrap().collect::<Result<Vec<_>,_>>().unwrap()
    };
    let before = snapshot(&connection);
    let (connection, ()) = run(connection).unwrap();
    assert_eq!(snapshot(&connection), before);
    assert!(connection
        .execute(
            "insert into mcp_policy_requests(request_id,idempotency_key_hash,policy_document_id,
           policy_document_digest,mode,canonical_policy_yaml,plan_json,created_at,expires_at)
         values('duplicate','hash-p','document','digest','merge','fixture','{}','now','later')",
            []
        )
        .is_err());
}

#[test]
fn late_malformed_mcp_index_rolls_back_earlier_resume_and_evidence_repairs() {
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
        | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
        | rusqlite::OpenFlags::SQLITE_OPEN_URI;
    let uri = "file:auxiliary-schema-rollback?mode=memory&cache=shared";
    let keeper = Connection::open_with_flags(uri, flags).unwrap();
    let connection = Connection::open_with_flags(uri, flags).unwrap();
    // Existing malformed MCP table lacks status/idempotency columns, so its
    // first index fails only after resume and evidence schemas were created.
    keeper
        .execute_batch(
            "create table mcp_policy_requests(request_id text primary key);
       insert into mcp_policy_requests values('historic');",
        )
        .unwrap();
    assert!(run(connection).is_err());
    let tables: Vec<String> = keeper
        .prepare("select name from sqlite_schema where type='table' order by name")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(tables, ["mcp_policy_requests"]);
    assert_eq!(
        keeper
            .query_row("select request_id from mcp_policy_requests", [], |row| {
                row.get::<_, String>(0)
            })
            .unwrap(),
        "historic"
    );
}

#[test]
fn fresh_auxiliary_refuses_preexisting_claim_and_evidence_before_repair() {
    let mut db = Connection::open_in_memory().unwrap();
    let transaction = db.transaction().unwrap();
    resume_base(&transaction).unwrap();
    transaction.execute(CLAIMS, []).unwrap();
    transaction.execute(
        "insert into guard_continuation_claims(request_id,offer_hash,action,state,claimed_at) values('old','offer','action','claimed','time')", [],
    ).unwrap();
    assert!(resume_fresh(&transaction).is_err());
    assert!(absent(&transaction, "guard_continuation_effects").is_ok());
    assert_eq!(
        transaction
            .query_row("select state from guard_continuation_claims", [], |row| row
                .get::<_, String>(0))
            .unwrap(),
        "claimed"
    );
    transaction.execute(EVIDENCE_BASE, []).unwrap();
    transaction
        .execute(
            "insert into guard_evidence(evidence_id,created_at) values('old','time')",
            [],
        )
        .unwrap();
    assert!(evidence_fresh(&transaction).is_err());
    assert_eq!(
        transaction
            .query_row("select evidence_id from guard_evidence", [], |row| row
                .get::<_, String>(
                0
            ))
            .unwrap(),
        "old"
    );
    assert!(absent(&transaction, "idx_evidence_created").is_ok());
    transaction.rollback().unwrap();
}
