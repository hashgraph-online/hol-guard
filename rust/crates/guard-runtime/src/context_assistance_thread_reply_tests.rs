use super::*;

#[test]
fn a_read_and_an_equal_reply_keep_the_attachment_route() {
    let mut admitted = 0;
    let mut admit = || {
        admitted += 1;
        Ok(())
    };
    let replies = vec!["first answer".to_owned()];
    assert!(with_validated_reply("new", &replies, 0, None, &mut admit).is_ok());
    assert!(with_validated_reply(
        "new",
        &replies,
        0,
        Some(("new", "first answer")),
        &mut admit,
    )
    .is_ok());
    assert_eq!(admitted, 2);
}

// Exercise the exact production admission fence with Guard's actual durable
// note journal and encrypted transcript, but no SDK, app or agent process.
// The adapter commits a synthetic attachment once, as take_turn does.
#[cfg(unix)]
#[test]
fn stale_and_conflicting_replies_do_not_mutate_the_durable_attachment_store() {
    use crate::encrypted_secret_store::EncryptedFileSecretStore;
    use guard_context_assistance::{ContextDocument, EvidenceCache, SavedNotes};
    use sha2::{Digest, Sha256};
    use std::collections::BTreeSet;

    let temp = tempfile::tempdir().unwrap();
    let home = crate::resident_state::ensure_private_directory(
        &temp.path().canonicalize().unwrap().join("guard-home"),
        true,
    )
    .unwrap();
    let cache = EvidenceCache::open(&home).unwrap();
    let key = EvidenceCache::key("claude-code", &home, &"a".repeat(64)).unwrap();
    let now = 1_700_000_000_000;
    let mut slot = cache.open_slot(&key, 1, now).unwrap();
    let existing = ContextDocument {
        id: "note:existing".into(),
        text: "Previously reviewed recipient note".into(),
        start_line: 1,
    };
    let expires = slot.expires_at_ms();
    let initial = vec![existing.clone()];
    slot.stage_notes("0", &initial, now).unwrap();
    slot.commit_notes(
        "1",
        Some(SavedNotes {
            documents: initial,
            basis: BTreeSet::from(["file:synthetic".into()]),
            version: "1".into(),
            valid_until_ms: expires,
        }),
        now,
    )
    .unwrap();
    let state = home
        .join("context-assistance/saved-evidence")
        .join(key)
        .join("state.json");
    let mut store = EncryptedFileSecretStore::new(&home);
    let record_key = format!("cluster_round_v1_{:x}", Sha256::digest(b"synthetic-network"));
    store.set_secret(&record_key, "synthetic prior transcript").unwrap();
    let record = store.path_for(&record_key);
    let snapshot = || {
        (
            std::fs::read(&state).unwrap(),
            std::fs::read(&record).unwrap(),
        )
    };
    let before = snapshot();
    let mut saved = false;
    {
        let mut admit = || {
            if !saved {
                let docs = vec![
                    existing.clone(),
                    ContextDocument {
                        id: "note:synthetic".into(),
                        text: "Synthetic reviewed attachment".into(),
                        start_line: 1,
                    },
                ];
                slot.stage_notes("1", &docs, now)?;
                slot.commit_notes(
                    "2",
                    Some(SavedNotes {
                        documents: docs,
                        basis: BTreeSet::from(["file:synthetic".into()]),
                        version: "2".into(),
                        valid_until_ms: expires,
                    }),
                    now,
                )?;
                store
                    .set_secret(&record_key, "synthetic successor transcript")
                    .map_err(|_| RuntimeError::TransportFailed)?;
                saved = true;
            }
            Ok(())
        };
        for reply in [("old", "stale"), ("other", "mismatch"), ("new", "")] {
            assert!(matches!(
                with_validated_reply("new", &[], 0, Some(reply), &mut admit),
                Err(RuntimeError::RequestInvalid)
            ));
            assert_eq!(snapshot(), before);
        }
        let replies = vec!["first answer".to_owned()];
        assert!(matches!(
            with_validated_reply(
                "new",
                &replies,
                0,
                Some(("new", "changed")),
                &mut admit,
            ),
            Err(RuntimeError::ScopeDenied)
        ));
        assert_eq!(snapshot(), before);

        with_validated_reply("new", &[], 0, Some(("new", "first answer")), &mut admit)
            .unwrap();
        let committed = snapshot();
        assert_ne!(committed, before);
        with_validated_reply(
            "new",
            &replies,
            0,
            Some(("new", "first answer")),
            &mut admit,
        )
        .unwrap();
        assert_eq!(snapshot(), committed);
    }
    assert!(saved);
    assert_eq!(slot.notes_version(), "2");
    assert!(!slot.has_pending_write());
    let documents = &slot.notes().unwrap().documents;
    assert_eq!(documents.len(), 2);
    assert!(documents.iter().any(|doc| doc.id == existing.id
        && doc.text == existing.text
        && doc.start_line == existing.start_line));
    assert!(documents.iter().any(|doc| doc.text == "Synthetic reviewed attachment"));
}
