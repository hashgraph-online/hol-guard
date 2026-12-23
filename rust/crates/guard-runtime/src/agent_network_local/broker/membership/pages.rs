use super::*;
use std::sync::Mutex;

// A preview must not move the worker past a membership update. These hints
// contain only IDs. Losing them on restart simply revisits the first page.
#[derive(PartialEq, Eq)]
struct Position {
    grant: String,
    lane: InboxLane,
    preview: bool,
}

type Positions = Mutex<Vec<(Position, String)>>;
static POSITIONS: Positions = Mutex::new(Vec::new());

pub(super) fn fetch(
    home: &Path,
    grant: &PairedGrant,
    lane: InboxLane,
    preview: bool,
    consume: impl FnOnce(Inbox) -> Reply,
) -> Reply {
    let key = Position {
        grant: grant.grant_id.clone(),
        lane,
        preview,
    };
    let token = grant.token.as_str();
    scan_with(
        &POSITIONS,
        key,
        |after| {
            let operation = match lane {
                InboxLane::Membership => BrokerOperation::MembershipInbox { token, after },
                InboxLane::Context => BrokerOperation::ContextInbox { token, after },
            };
            read_inbox(&exchange(home, operation, &Value::Null)?)
        },
        |inbox| consume(inbox).map(|reply| progress(preview, reply)),
    )
}

fn progress(preview: bool, reply: Value) -> (Value, bool) {
    // A lost preview response must leave the matching page available for retry.
    let advance = !preview || reply["invite"].is_null();
    (reply, advance)
}

fn scan_with<T>(
    positions: &Positions,
    key: Position,
    get: impl FnOnce(Option<&str>) -> Result<Inbox, (u16, Value)>,
    consume: impl FnOnce(Inbox) -> Result<(T, bool), (u16, Value)>,
) -> Result<T, (u16, Value)> {
    let lock = || {
        positions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    let start = lock()
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, id)| id.clone());
    let page = get(start.as_deref())?;
    let full = page.items.len() == MEMBERSHIP_INBOX_LIMIT;
    let invalid = page
        .items
        .iter()
        .any(|item| Some(&item.message_id) == start.as_ref())
        || (full
            && page
                .items
                .last()
                .is_some_and(|item| !is_uuid(&item.message_id)));
    let after = page
        .items
        .last()
        .filter(|_| full && !invalid)
        .map(|item| item.message_id.clone());
    // Fatal apply or acknowledgment errors must retry from the same position.
    // Ordinary deferrals complete successfully and let later messages through.
    let result = if invalid {
        Err((502, json!({"error":"broker_membership_inbox_invalid"})))
    } else {
        let (value, advance) = consume(page)?;
        if !advance {
            return Ok(value);
        }
        Ok(value)
    };
    let mut saved = lock();
    if saved.iter().find(|(k, _)| *k == key).map(|(_, id)| id) == start.as_ref() {
        saved.retain(|(k, _)| *k != key);
        if let Some(id) = after {
            // One preview and two polling lanes per active runtime.
            if saved.len() >= 3 * relay_worker::ACTIVE_RUNTIME_LIMIT {
                saved.remove(0);
            }
            saved.push((key, id));
        }
    }
    result
}

#[cfg(test)]
mod checks {
    use super::*;

    fn scan(
        positions: &Positions,
        key: Position,
        get: impl FnOnce(Option<&str>) -> Result<Inbox, (u16, Value)>,
    ) -> Result<Inbox, (u16, Value)> {
        scan_with(positions, key, get, |inbox| Ok((inbox, true)))
    }

    fn key(grant: &str, lane: InboxLane, preview: bool) -> Position {
        Position {
            grant: grant.to_owned(),
            lane,
            preview,
        }
    }

    fn page(range: std::ops::Range<usize>) -> Inbox {
        let items: Vec<_> = range
            .map(|i| {
                let id = format!("00000000-0000-4000-8000-{i:012}");
                super::super::tests::item(&id, i as u64, Some(MEMBERSHIP_CONVERSATION_ID))
            })
            .collect();
        read_inbox(&serde_json::to_vec(&json!({"items":items,"ciphertext":true})).unwrap()).unwrap()
    }

    #[test]
    fn deferred_page_cannot_hide_the_next_update_or_move_another_inbox() {
        let saved = Mutex::new(Vec::new());
        let worker = || key("one", InboxLane::Membership, false);
        let first = scan(&saved, worker(), |after| {
            assert_eq!(after, None);
            Ok(page(0..8))
        })
        .unwrap();
        let result = process_batch(
            first,
            InboxLane::Membership,
            |_| (409, Value::Null),
            |_, _| panic!("deferred items must remain pending"),
        )
        .unwrap();
        assert_eq!(result["deferred"], 8);
        for other in [
            key("two", InboxLane::Membership, false),
            key("one", InboxLane::Context, false),
        ] {
            scan(&saved, other, |after| {
                assert_eq!(after, None);
                Ok(page(0..0))
            })
            .unwrap();
        }
        let preview = || key("one", InboxLane::Membership, true);
        scan(&saved, preview(), |after| {
            assert_eq!(after, None);
            Ok(page(0..8))
        })
        .unwrap();
        scan(&saved, preview(), |after| {
            assert!(after.is_some());
            Ok(page(8..9))
        })
        .unwrap();
        let failure = scan_with(
            &saved,
            worker(),
            |_| Ok(page(8..16)),
            |inbox| {
                process_batch(
                    inbox,
                    InboxLane::Membership,
                    |_| (503, Value::Null),
                    |_, _| panic!("aborted batches cannot acknowledge the failed item"),
                )
                .map(|reply| progress(false, reply))
            },
        );
        assert_eq!(failure, Err((503, Value::Null)));
        let second = scan(&saved, worker(), |after| {
            assert_eq!(after, Some("00000000-0000-4000-8000-000000000007"));
            Ok(page(8..9))
        })
        .unwrap();
        assert_eq!(second.items[0].envelope.epoch, 8);
        assert!(saved.lock().unwrap().is_empty());
    }

    #[test]
    fn retry_after_lost_preview_reads_the_same_full_page() {
        let saved = Mutex::new(Vec::new());
        let preview = || key("one", InboxLane::Membership, true);
        scan_with(
            &saved,
            preview(),
            |_| Ok(page(0..8)),
            |_| Ok(progress(true, json!({"invite":null}))),
        )
        .unwrap();
        for _ in 0..2 {
            scan_with(
                &saved,
                preview(),
                |after| {
                    assert_eq!(after, Some("00000000-0000-4000-8000-000000000007"));
                    Ok(page(8..16))
                },
                |_| Ok(progress(true, json!({"invite":{"id":"match"}}))),
            )
            .unwrap();
        }
    }

    #[test]
    fn repeated_cursor_is_rejected_and_resets_the_scan() {
        let saved = Mutex::new(Vec::new());
        let preview = || key("one", InboxLane::Membership, true);
        scan(&saved, preview(), |_| Ok(page(0..8))).unwrap();
        let error = scan(&saved, preview(), |_| Ok(page(0..8))).err().unwrap();
        assert_eq!(
            error,
            (502, json!({"error":"broker_membership_inbox_invalid"}))
        );
        assert!(saved.lock().unwrap().is_empty());
    }
}
