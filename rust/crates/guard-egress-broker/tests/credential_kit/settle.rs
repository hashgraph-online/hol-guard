//! How a release on the credential route is settled.

use super::*;

/// An Allow once answer for every held effect that records how each release
/// was settled.
#[derive(Debug, Default)]
struct OnceSettled(Mutex<Vec<bool>>);

impl EffectRelease for OnceSettled {
    fn release(&self, _effect: &HeldEffect) -> Release {
        Release::Once
    }

    fn ask(&self, _effect: &HeldEffect) {}

    fn settled(&self, _effect: &HeldEffect, sent: bool) {
        self.0.lock().unwrap().push(sent);
    }
}

#[test]
fn a_request_an_allow_once_answer_releases_is_settled_once_it_is_sent() {
    let releaser = Arc::new(OnceSettled::default());
    let lending = remote_with(true, Some(releaser.clone()));
    let (status, _, _) = lending.send(
        GIT,
        format!("POST /example-org/private/settings HTTP/1.1\r\nHost: {GIT}\r\nContent-Length: 0\r\n\r\n")
            .as_bytes(),
    );
    assert_eq!(status, 200);
    assert_eq!(*releaser.0.lock().unwrap(), vec![true]);
}

#[test]
fn an_answer_spent_on_a_batch_past_the_budget_is_put_back() {
    // The policy holds large-file downloads, so the batch takes an answer;
    // one past the session's budget never leaves, and the answer is put back.
    let held = guard_contracts::EffectPolicySet::compile(
        guard_contracts::EffectRegistry::built_in(),
        &[guard_contracts::EffectPolicyV1 {
            schema_version: guard_contracts::EffectPolicySchemaVersion::V1,
            id: "local.hold-fetch".to_owned(),
            source: guard_contracts::EffectPolicySource::Local,
            rules: vec![guard_contracts::EffectPolicyRuleV1 {
                id: "hold-fetch".to_owned(),
                classes: vec!["git.fetch.pinned".to_owned()],
                target_digests: None,
                outcome: guard_contracts::EffectPolicyOutcome::Held,
            }],
        }],
    )
    .unwrap();
    let releaser = Arc::new(OnceSettled::default());
    let open = remote_governed(false, Some(releaser.clone()), Arc::new(held));
    let batch = format!(
        r#"{{"operation":"download","objects":[{}]}}"#,
        vec![r#"{"oid":"0","size":1}"#; 400].join(",")
    );
    let (status, refusal, _) = open.send(
        GIT,
        format!(
            "POST /example-org/private.git/info/lfs/objects/batch HTTP/1.1\r\nHost: {GIT}\r\nContent-Length: {}\r\n\r\n{batch}",
            batch.len()
        )
        .as_bytes(),
    );
    assert_eq!((status, refusal.as_str()), (403, "broker_web_read_budget"));
    assert_eq!(open.hits.load(Ordering::SeqCst), 0);
    assert_eq!(*releaser.0.lock().unwrap(), vec![false]);
}
