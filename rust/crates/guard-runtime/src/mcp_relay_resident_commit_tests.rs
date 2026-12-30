//! What the relay does with the tickets of answers it has used.

use super::*;

#[test]
fn a_fill_is_still_named_when_its_commit_is_sent_again() {
    let mut commits = Commits {
        due: vec!["e:1".to_owned(), "e:2".to_owned()],
        retained: VecDeque::new(),
        filled: vec!["e:2".to_owned()],
    };
    let mut sent = Vec::new();
    commits.settle(|ticket, filled| {
        sent.push((ticket.to_owned(), filled));
        if ticket == "e:1" {
            Sent::Committed
        } else {
            Sent::Retained
        }
    });
    commits.due.push("e:3".to_owned());
    commits.settle(|ticket, filled| {
        sent.push((ticket.to_owned(), filled));
        Sent::Committed
    });
    let expected = [("e:1", false), ("e:2", true), ("e:2", true), ("e:3", false)];
    assert_eq!(
        sent,
        expected.map(|(ticket, filled)| (ticket.to_owned(), filled))
    );
    assert!(commits.filled.is_empty());
}

#[test]
fn commit_answers_map_to_what_the_resident_kept() {
    let answer = |committed: Value, retained: Value| {
        let body =
            json!({"schema": COMMIT_RESULT_SCHEMA, "committed": committed, "retained": retained});
        committed_answer(&body)
    };
    assert_eq!(answer(json!(true), json!(false)), Sent::Committed);
    assert_eq!(answer(json!(false), json!(true)), Sent::Retained);
    assert_eq!(answer(json!(false), json!(false)), Sent::Gone);
    assert_eq!(answer(json!(null), json!(false)), Sent::Retained);
    let foreign = json!({"schema": "other", "committed": false, "retained": false});
    assert_eq!(committed_answer(&foreign), Sent::Retained);
    assert_eq!(committed(b"not json"), Sent::Retained);
    // Without a reachable resident the ticket is kept for a retry.
    assert_eq!(authority().commit("e:1", false), Sent::Retained);
}

fn committed_answer(body: &Value) -> Sent {
    committed(&serde_json::to_vec(body).unwrap())
}
