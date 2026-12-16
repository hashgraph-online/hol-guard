use std::sync::Mutex;

use super::*;

#[derive(Debug, Default)]
struct Fixed {
    answer: Option<Release>,
    asked: Mutex<Vec<HeldEffect>>,
    unattended: bool,
}

impl EffectRelease for Fixed {
    fn release(&self, _effect: &HeldEffect) -> Release {
        self.answer.unwrap_or(Release::Ask)
    }

    fn ask(&self, effect: &HeldEffect) {
        self.asked.lock().unwrap().push(effect.clone());
    }

    fn unattended(&self) -> bool {
        self.unattended
    }
}

fn effect(class: &str) -> HeldEffect {
    HeldEffect {
        session: "s1".to_owned(),
        kind: EffectReviewKindV1::Held,
        tier: EffectTier::HeldCrossing,
        binding: http_binding(
            class,
            Some("code-host-api"),
            "api.example.test",
            "DELETE",
            "/v1/items/7",
            &[],
            b"",
        )
        .unwrap(),
        preview: http_preview("api.example.test", "DELETE", "/v1/items/7"),
    }
}

#[test]
fn without_a_releaser_nothing_is_released_or_recorded() {
    assert_eq!(check(None, &effect("cloud.delete.held")), Release::Ask);
}

#[test]
fn an_unanswered_effect_is_held_and_recorded() {
    let releaser = Fixed::default();
    let held = effect("cloud.delete.held");
    assert_eq!(check(Some(&releaser), &held), Release::Ask);
    assert_eq!(*releaser.asked.lock().unwrap(), vec![held]);
}

#[test]
fn an_answered_effect_is_released_without_a_review() {
    for answer in [Release::Once, Release::Always] {
        let releaser = Fixed {
            answer: Some(answer),
            ..Fixed::default()
        };
        assert_eq!(check(Some(&releaser), &effect("cloud.delete.held")), answer);
        assert!(releaser.asked.lock().unwrap().is_empty());
    }
}

#[test]
fn on_an_unattended_host_an_unanswered_effect_is_refused_and_not_recorded() {
    let releaser = Fixed {
        unattended: true,
        ..Fixed::default()
    };
    let refused = check(Some(&releaser), &effect("cloud.delete.held"));
    assert_eq!(refused, Release::Refuse);
    assert!(!refused.releases());
    assert!(releaser.asked.lock().unwrap().is_empty());
}

#[test]
fn on_an_unattended_host_a_saved_answer_or_a_grant_still_releases() {
    for answer in [Release::Once, Release::Always, Release::Grant] {
        let releaser = Fixed {
            answer: Some(answer),
            unattended: true,
            ..Fixed::default()
        };
        let released = check(Some(&releaser), &effect("cloud.delete.held"));
        assert_eq!(released, answer);
        assert!(released.releases());
    }
}

#[test]
fn the_key_binds_class_host_method_path_and_credential_and_the_digest_the_request() {
    let base = |class: &str, credential: Option<&str>, method: &str, target: &str, body: &[u8]| {
        http_binding(
            class,
            credential,
            "api.example.test",
            method,
            target,
            &[],
            body,
        )
        .unwrap()
    };
    let one = base(
        "cloud.delete.held",
        Some("code-host-api"),
        "DELETE",
        "/v1/items/7",
        b"",
    );
    let query = base(
        "cloud.delete.held",
        Some("code-host-api"),
        "DELETE",
        "/v1/items/7?x=1",
        b"",
    );
    let body = base(
        "cloud.delete.held",
        Some("code-host-api"),
        "DELETE",
        "/v1/items/7",
        b"{}",
    );
    assert_eq!(one.key, query.key, "the query is not part of the target");
    assert_ne!(one.digest, query.digest, "the query is part of the request");
    assert_eq!(one.key, body.key);
    assert_ne!(one.digest, body.digest);
    for other in [
        base(
            "cloud.update.held",
            Some("code-host-api"),
            "DELETE",
            "/v1/items/7",
            b"",
        ),
        base("cloud.delete.held", None, "DELETE", "/v1/items/7", b""),
        base(
            "cloud.delete.held",
            Some("package-registry"),
            "DELETE",
            "/v1/items/7",
            b"",
        ),
        base(
            "cloud.delete.held",
            Some("code-host-api"),
            "POST",
            "/v1/items/7",
            b"",
        ),
        base(
            "cloud.delete.held",
            Some("code-host-api"),
            "DELETE",
            "/v1/items/8",
            b"",
        ),
    ] {
        assert_ne!(one.key, other.key);
    }
    assert!(http_binding("Not A Class", None, "h", "GET", "/", &[], b"").is_none());
}

#[test]
fn a_changed_forwarded_header_is_a_different_payload_but_transport_headers_are_not() {
    let header = |name: &str, value: &str| (name.to_owned(), value.to_owned());
    let bind = |headers: &[(String, String)]| {
        let class = "cloud.delete.held";
        let target = "/v1/items/7";
        http_binding(
            class,
            Some("code-host-api"),
            "api.example.test",
            "POST",
            target,
            headers,
            b"{}",
        )
        .unwrap()
    };
    let asked = bind(&[
        header("Content-Type", "application/json"),
        header("Content-Length", "2"),
        header("Host", "api.example.test"),
    ]);
    // The same request again, its transport headers set anew and reordered.
    let retried = bind(&[
        header("host", "api.example.test"),
        header("content-type", " application/json "),
        header("Connection", "keep-alive"),
        header("Content-Length", "2"),
    ]);
    assert_eq!(asked, retried);
    for changed in [
        vec![header("Content-Type", "application/x-www-form-urlencoded")],
        vec![
            header("Content-Type", "application/json"),
            header("X-Request-Data", "other"),
        ],
    ] {
        let other = bind(&changed);
        assert_eq!(asked.key, other.key);
        assert_ne!(asked.digest, other.digest);
    }
}

#[test]
fn the_preview_never_carries_the_query() {
    let preview = http_preview("api.example.test", "GET", "/v1/export?token=synthetic#frag");
    assert_eq!(preview.destination, "api.example.test");
    assert_eq!(preview.operation, "GET");
    assert_eq!(preview.items, vec!["/v1/export".to_owned()]);
}

#[test]
fn a_refusal_policy_could_permit_records_a_proposal_and_unknown_records_none() {
    assert_eq!(
        proposal(
            "s1",
            crate::http_effect::UNKNOWN,
            EffectTier::Denied,
            "api.example.test",
            "POST",
            "/v1/items",
        ),
        None
    );
    let refused = proposal(
        "s1",
        "cloud.delete.held",
        EffectTier::Denied,
        "api.example.test",
        "DELETE",
        "/v1/items/7?token=synthetic",
    )
    .unwrap();
    assert_eq!(refused.kind, EffectReviewKindV1::Proposal);
    assert_eq!(
        refused.preview,
        http_preview("api.example.test", "DELETE", "/v1/items/7")
    );
    let releaser = Fixed::default();
    assert_eq!(check(Some(&releaser), &refused), Release::Ask);
    assert_eq!(*releaser.asked.lock().unwrap(), vec![refused.clone()]);
    let answered = Fixed {
        answer: Some(Release::Always),
        ..Fixed::default()
    };
    assert!(check(Some(&answered), &refused).releases());
}
