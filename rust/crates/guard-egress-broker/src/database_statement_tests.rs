use super::{classify, StatementClass, MAX_TOKENS};

fn class(text: &str) -> StatementClass {
    classify(text.as_bytes())
}

#[test]
fn plain_reads_are_lent() {
    for text in [
        "SELECT id, name FROM items WHERE id = $1",
        "select count(*) from items",
        "WITH recent AS (SELECT * FROM items ORDER BY id DESC LIMIT 5) SELECT * FROM recent",
        "SELECT lower(name) || '-' || id::text FROM items",
        "SELECT payload->>'kind' FROM events WHERE payload @> '{\"a\":1}'",
        "TABLE items",
        "VALUES (1, 'a'), (2, 'b')",
        "SHOW search_path",
        "EXPLAIN SELECT * FROM items",
        "SELECT 1; SELECT 2;",
        "SELECT $tag$ drop table items $tag$",
        "SELECT 'it''s'; -- drop table items",
        "SELECT /* delete /* nested */ */ 1",
        "SELECT * FROM items WHERE id IN (SELECT item FROM picks)",
        "SELECT substring(name from 1 for 3) FROM items",
    ] {
        assert_eq!(class(text), StatementClass::Read, "{text}");
    }
}

#[test]
fn plain_transaction_control_is_lent() {
    for text in [
        "BEGIN",
        "begin read only",
        "START TRANSACTION",
        "COMMIT",
        "ROLLBACK",
        "END",
    ] {
        assert_eq!(class(text), StatementClass::Transaction, "{text}");
    }
}

#[test]
fn destruction_gets_its_own_class() {
    assert_eq!(class("DROP TABLE items"), StatementClass::Drop);
    assert_eq!(class("truncate items"), StatementClass::Truncate);
    assert_eq!(class("DELETE FROM items"), StatementClass::UnboundedWrite);
    assert_eq!(
        class("UPDATE items SET name = 'x'"),
        StatementClass::UnboundedWrite
    );
    assert_eq!(
        class("DELETE FROM items WHERE id = 4"),
        StatementClass::Write
    );
    assert_eq!(class("INSERT INTO items VALUES (1)"), StatementClass::Write);
    assert_eq!(class("SELECT 1; DROP TABLE items"), StatementClass::Drop);
}

#[test]
fn reads_that_write_lock_or_call_unknown_functions_are_held() {
    for (text, expected) in [
        (
            "WITH gone AS (DELETE FROM items RETURNING id) SELECT * FROM gone",
            StatementClass::Write,
        ),
        (
            "SELECT * INTO copy_of_items FROM items",
            StatementClass::Write,
        ),
        ("SELECT * FROM items FOR UPDATE", StatementClass::Unknown),
        (
            "SELECT * FROM items FOR NO KEY UPDATE",
            StatementClass::Unknown,
        ),
        ("SELECT pg_sleep(10)", StatementClass::Unknown),
        ("SELECT nextval('items_id_seq')", StatementClass::Unknown),
        ("SELECT pg_catalog.lower('A')", StatementClass::Unknown),
        ("SELECT \"lower\"('A')", StatementClass::Unknown),
        ("SELECT 1 +++ 2", StatementClass::Unknown),
        ("EXPLAIN ANALYZE DELETE FROM items", StatementClass::Unknown),
        ("EXPLAIN ANALYZE SELECT 1", StatementClass::Unknown),
        ("SHOW TRANSACTION ISOLATION LEVEL", StatementClass::Unknown),
    ] {
        assert_eq!(class(text), expected, "{text}");
    }
}

#[test]
fn settings_and_write_transactions_are_held() {
    for text in [
        "SET default_transaction_read_only = off",
        "RESET ALL",
        "BEGIN READ WRITE",
        "START TRANSACTION ISOLATION LEVEL SERIALIZABLE",
        "COPY items TO STDOUT",
        "CALL refresh_items()",
        "DO $$ BEGIN DELETE FROM items; END $$",
        "LISTEN items",
        "VACUUM items",
    ] {
        assert_eq!(class(text), StatementClass::Unknown, "{text}");
    }
}

#[test]
fn a_line_comment_ends_at_a_carriage_return() {
    assert_eq!(
        class("select 1 --\r; set default_transaction_read_only = off"),
        StatementClass::Unknown
    );
    assert_eq!(
        class("select 1 --\r; delete from items"),
        StatementClass::UnboundedWrite
    );
    assert_eq!(class("select 1 -- a note\r"), StatementClass::Read);
    assert_eq!(class("select 1 -- a note\r\n"), StatementClass::Read);
}

#[test]
fn text_the_lexer_cannot_read_whole_is_unknown() {
    for text in [
        "SELECT 'open",
        "SELECT \"open",
        "SELECT /* open",
        "SELECT $tag$ open",
        "SELECT naïve FROM items",
        "",
    ] {
        let expected = if text.is_empty() {
            StatementClass::Read
        } else {
            StatementClass::Unknown
        };
        assert_eq!(class(text), expected, "{text}");
    }
    assert_eq!(classify(&[0xff, 0xfe]), StatementClass::Unknown);
}

#[test]
fn only_reads_and_plain_transactions_lend() {
    assert!(StatementClass::Read.lends());
    assert!(StatementClass::Transaction.lends());
    for held in [
        StatementClass::Write,
        StatementClass::UnboundedWrite,
        StatementClass::Truncate,
        StatementClass::Drop,
        StatementClass::Unknown,
    ] {
        assert!(!held.lends(), "{}", held.as_str());
    }
}

#[test]
fn a_statement_past_the_token_budget_is_unknown() {
    let within = format!("select 1{}", ",1".repeat(MAX_TOKENS / 2 - 2));
    assert_eq!(classify(within.as_bytes()), StatementClass::Read);
    // Exactly at the budget, trailing space or a comment still lexes.
    let at = format!("select 1{}", ",1".repeat(MAX_TOKENS / 2 - 1));
    assert_eq!(classify(at.as_bytes()), StatementClass::Read);
    assert_eq!(classify(format!("{at} ").as_bytes()), StatementClass::Read);
    assert_eq!(
        classify(format!("{at} -- end").as_bytes()),
        StatementClass::Read
    );
    let one_more = format!("{at},");
    assert_eq!(classify(one_more.as_bytes()), StatementClass::Unknown);
    let past = format!("select 1{}", ",1".repeat(MAX_TOKENS));
    assert_eq!(classify(past.as_bytes()), StatementClass::Unknown);
}

#[test]
fn an_escape_string_keeps_its_escapes_across_a_continuation() {
    for text in [
        r"SELECT E'it\'s here'",
        "SELECT E'it'\n'\\'s here'",
        "SELECT 'plain'\n'continued'",
    ] {
        assert_eq!(class(text), StatementClass::Read, "{text}");
    }
    // A continued part without the escape still ends at its apostrophe, so
    // what follows is read as the statement it is.
    assert_eq!(
        class("SELECT 'a'\n'b'; DROP TABLE items"),
        StatementClass::Drop
    );
}

#[test]
fn a_comment_between_string_parts_leaves_the_statement_unreadable() {
    for text in [
        "select E'a' --c\n'b\\' '; delete from t -- '",
        "select 'a' --c\n'b'",
        "select 'a' /* c */\n'b'",
    ] {
        assert_eq!(classify(text.as_bytes()), StatementClass::Unknown, "{text}");
    }
    assert_eq!(classify(b"select 'a' -- note\n"), StatementClass::Read);
}
