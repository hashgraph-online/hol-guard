use super::*;

fn request(home: &Path, profile: Value, diagnosis: Diagnosis) -> RecordRequest {
    RecordRequest {
        guard_home: home.display().to_string(),
        source: "fixture".to_owned(),
        harness: "omp".to_owned(),
        required_execution_profile: Some(profile),
        reason_code: "fixture_denial".to_owned(),
        exit_code: 126,
        payload: None,
        budget_ms: 9_000,
        diagnosis,
    }
}

fn reply(wire: &HookEvidenceWriterRequestV1, bound: bool) -> Vec<u8> {
    let digest = request_digest_with_limit(wire, MAX_REQUEST_BYTES).unwrap();
    serde_json::to_vec(&json!({
        "schema": HOOK_EVIDENCE_WRITER_RESULT_SCHEMA,
        "request_id": wire.request_id,
        "request_sha256": if bound { digest.as_str() } else { "another request" },
        "status": "ok",
        "code": "ok",
        "payload": {"queued": true},
    }))
    .unwrap()
}

fn saved(home: &Path) -> Vec<spool::SpooledFailure> {
    let mut found = Vec::new();
    spool::drain(home, |failure| {
        found.push(failure.clone());
        true
    });
    found
}

fn diagnosis() -> Diagnosis {
    Diagnosis {
        cause: Some("resident_ack_timeout".to_owned()),
        direct_defer: Some("payload_unsupported".to_owned()),
        authority_elapsed_ms: Some(8_412),
        message_digest: Some(message_digest(SANDBOX_MESSAGE)),
    }
}

const SANDBOX_MESSAGE: &str = "The workspace sandbox directory is unavailable.";

#[test]
fn launcher_projects_the_failure_and_accepts_only_its_bound_receipt() {
    for (profile, kind, response, expected) in [
        (
            json!("pytest-v1"),
            "pytest-v1",
            Ok(true),
            Recording::Recorded,
        ),
        (json!(""), "unauthorized", Ok(false), Recording::Saved),
        (
            json!({}),
            "unauthorized",
            Err(DirectMiss::Send),
            Recording::Saved,
        ),
        (
            json!({}),
            "unauthorized",
            Err(DirectMiss::NoResident),
            Recording::Saved,
        ),
        (
            json!({}),
            "unauthorized",
            Err(DirectMiss::Late),
            Recording::Saved,
        ),
    ] {
        let home = tempfile::tempdir().unwrap();
        let mut sent_id = None;
        let recorded = report(
            request(home.path(), profile, diagnosis()),
            |directory, body, _deadline| {
                assert_eq!(directory, home.path().join("native-runtime"));
                let envelope: Value = serde_json::from_slice(body).unwrap();
                assert_eq!(envelope["operation"], "hook_evidence_writer");
                assert_eq!(envelope["deadline_budget_ms"], 500);
                assert_eq!(envelope["request"]["action"], "submit_contained_failure");
                assert_eq!(envelope["request"]["source"], "fixture");
                assert_eq!(envelope["request"]["kind"], kind);
                assert_eq!(envelope["request"]["reason_code"], "fixture_denial");
                assert_eq!(envelope["request"]["exit_code"], 126);
                assert_eq!(
                    envelope["request"]["diagnosis"]["cause"],
                    "resident_ack_timeout"
                );
                assert!(envelope["request"]
                    .get("required_execution_profile")
                    .is_none());
                let id = envelope["request"]["failure_id"].as_str().unwrap();
                assert!(is_failure_id(id));
                sent_id = Some(id.to_owned());
                let wire: HookEvidenceWriterRequestV1 =
                    serde_json::from_value(envelope["request"].clone()).unwrap();
                response.map(|bound| reply(&wire, bound))
            },
        );
        assert_eq!(recorded, expected);
        let saved = saved(home.path());
        if expected == Recording::Recorded {
            assert!(saved.is_empty(), "a recorded failure is not saved again");
        } else {
            let [failure] = saved.as_slice() else {
                panic!("a missed failure is saved once, got {saved:?}");
            };
            assert_eq!(failure.kind, kind);
            assert_eq!(failure.reason_code, "fixture_denial");
            assert_eq!(failure.diagnosis, diagnosis());
            // An unbound reply may still have been recorded: the saved copy
            // names the same failure, so the two are one.
            if sent_id.is_some() {
                assert_eq!(failure.failure_id, sent_id);
            }
        }
    }
}

#[test]
fn an_exhausted_budget_saves_the_failure_without_sending() {
    let home = tempfile::tempdir().unwrap();
    let mut asked = request(home.path(), json!({}), Diagnosis::default());
    asked.budget_ms = 0;
    let recorded = report(asked, |_, _, _| panic!("no budget left to send"));
    assert_eq!(recorded, Recording::Saved);
    assert_eq!(saved(home.path()).len(), 1);
}

#[test]
fn a_failure_that_cannot_be_saved_keeps_the_miss_answer() {
    for (response, expected) in [
        (Err(DirectMiss::Send), Recording::Unrecorded),
        (Err(DirectMiss::NoResident), Recording::LegacyRoute),
    ] {
        let home = tempfile::tempdir().unwrap();
        // A file where the state directory belongs: nothing can be saved.
        std::fs::write(home.path().join("native-runtime"), b"").unwrap();
        let recorded = report(
            request(home.path(), json!({}), Diagnosis::default()),
            |_, _, _| response,
        );
        assert_eq!(recorded, expected);
    }
}

#[test]
fn a_diagnosis_carries_only_codes_and_a_bounded_time() {
    assert!(diagnosis().is_valid());
    for bad in [
        Diagnosis {
            cause: Some("has space".to_owned()),
            ..Diagnosis::default()
        },
        Diagnosis {
            direct_defer: Some(String::new()),
            ..Diagnosis::default()
        },
        Diagnosis {
            authority_elapsed_ms: Some(MAX_ELAPSED_MS + 1),
            ..Diagnosis::default()
        },
        Diagnosis {
            message_digest: Some("ABCDEF012345".to_owned()),
            ..Diagnosis::default()
        },
        Diagnosis {
            message_digest: Some("a/b/c/d/e/ff".to_owned()),
            ..Diagnosis::default()
        },
    ] {
        assert!(!bad.is_valid(), "{bad:?}");
    }
    let id = new_failure_id().unwrap();
    let event = failure_event(
        "omp",
        "unauthorized",
        "fixture_denial",
        126,
        &diagnosis(),
        Some(&id),
    );
    assert_eq!(event["failure_id"], id.as_str());
    assert_eq!(event["cause"], "resident_ack_timeout");
    assert_eq!(event["direct_defer"], "payload_unsupported");
    assert_eq!(event["authority_elapsed_ms"], 8_412);
    // The digest names the site, not the text: twelve hex digits, the same
    // for the same message and different for another.
    let digest = event["message_digest"].as_str().unwrap();
    assert_eq!(digest.len(), 12);
    assert_eq!(digest, message_digest(SANDBOX_MESSAGE));
    assert_ne!(digest, message_digest("Invalid workspace sandbox plan."));
    let plain = failure_event(
        "omp",
        "unauthorized",
        "fixture_denial",
        126,
        &Diagnosis::default(),
        None,
    );
    assert_eq!(plain.len(), 4);
    assert!(!is_failure_id("ABC"));
    assert!(!is_failure_id(&"g".repeat(32)));
}
