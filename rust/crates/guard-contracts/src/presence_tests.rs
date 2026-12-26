use super::*;
use crate::effect_model::{compute_effect_digest, compute_effect_key};

const NOW: i64 = 1_800_000_000;

fn hex(fill: char) -> Sha256Hex {
    Sha256Hex::try_from(fill.to_string().repeat(64)).unwrap()
}

fn class(id: &str) -> EffectClassId {
    EffectClassId::try_from(id.to_owned()).unwrap()
}

fn binding(id: &str, payload: char) -> EffectBindingV1 {
    let class = class(id);
    let key = compute_effect_key(&class, &hex('a'), Some(&hex('c')), &[]).unwrap();
    let digest = compute_effect_digest(&key, &hex(payload)).unwrap();
    EffectBindingV1 { class, key, digest }
}

fn challenge(subject: Sha256Hex) -> PresenceChallengeV1 {
    PresenceChallengeV1::new(
        "review-1",
        PresencePurposeV1::EffectAnswer,
        subject,
        "1".repeat(64),
        NOW + 300,
    )
}

fn assertion(challenge: &PresenceChallengeV1) -> PresenceAssertionV1 {
    PresenceAssertionV1 {
        schema: PRESENCE_ASSERTION_SCHEMA.to_owned(),
        device_id: "device-1".to_owned(),
        request_id: challenge.request_id.clone(),
        purpose: challenge.purpose,
        subject: challenge.subject.clone(),
        nonce: challenge.nonce.clone(),
        method: PresenceMethodV1::PlatformBiometrics,
        issued_at: NOW,
        expires_at: NOW + 60,
        signature: "sig".to_owned(),
    }
}

#[test]
fn allow_once_and_always_allow_bind_different_subjects() {
    let effect = binding("git.push.protected", 'd');
    let once = answer_subject(EffectChoiceV1::AllowOnce, &effect).unwrap();
    let always = answer_subject(EffectChoiceV1::AlwaysAllow, &effect).unwrap();
    assert_ne!(once, always);
    // Allow once moves with the payload; Always allow does not.
    let other = binding("git.push.protected", 'e');
    assert_ne!(
        once,
        answer_subject(EffectChoiceV1::AllowOnce, &other).unwrap()
    );
    assert_eq!(
        always,
        answer_subject(EffectChoiceV1::AlwaysAllow, &other).unwrap()
    );
    // The class is part of the subject even when key and digest are replayed.
    let forged = EffectBindingV1 {
        class: class("git.push.force"),
        ..effect.clone()
    };
    assert_ne!(
        always,
        answer_subject(EffectChoiceV1::AlwaysAllow, &forged).unwrap()
    );
}

#[test]
fn an_assertion_answers_only_its_own_challenge() {
    let effect = binding("git.push.protected", 'd');
    let asked = challenge(answer_subject(EffectChoiceV1::AllowOnce, &effect).unwrap());
    let signed = assertion(&asked);
    assert_eq!(signed.answers(&asked, NOW + 1), Ok(()));

    let mut other = asked.clone();
    other.nonce = "2".repeat(64);
    assert_eq!(
        signed.answers(&other, NOW + 1),
        Err(PresenceError::Mismatch)
    );
    let mut other = asked.clone();
    other.request_id = "review-2".to_owned();
    assert_eq!(
        signed.answers(&other, NOW + 1),
        Err(PresenceError::Mismatch)
    );
    let mut other = asked.clone();
    other.subject = answer_subject(EffectChoiceV1::AlwaysAllow, &effect).unwrap();
    assert_eq!(
        signed.answers(&other, NOW + 1),
        Err(PresenceError::Mismatch)
    );
    let mut other = asked.clone();
    other.purpose = PresencePurposeV1::MissionGrant;
    assert_eq!(
        signed.answers(&other, NOW + 1),
        Err(PresenceError::Mismatch)
    );
}

#[test]
fn an_assertion_is_short_lived() {
    let asked = challenge(hex('b'));
    let signed = assertion(&asked);
    assert_eq!(
        signed.answers(&asked, NOW + 60),
        Err(PresenceError::Expired)
    );
    assert_eq!(
        signed.answers(&asked, NOW - 31),
        Err(PresenceError::NotYetValid)
    );

    let mut long = signed.clone();
    long.expires_at = NOW + MAX_PRESENCE_LIFETIME_SECS + 1;
    assert_eq!(long.answers(&asked, NOW + 1), Err(PresenceError::Lifetime));
    let mut backwards = signed.clone();
    backwards.expires_at = NOW;
    assert_eq!(backwards.answers(&asked, NOW), Err(PresenceError::Lifetime));
    // A lifetime too wide for an i64 is refused, not wrapped or panicked on.
    let mut overflow = signed.clone();
    overflow.issued_at = i64::MIN;
    assert_eq!(overflow.answers(&asked, NOW), Err(PresenceError::Lifetime));
    // Never past the challenge's own expiry.
    let mut late = asked.clone();
    late.expires_at = NOW + 30;
    assert_eq!(signed.answers(&late, NOW + 1), Err(PresenceError::Lifetime));
}

#[test]
fn malformed_assertions_are_refused() {
    let asked = challenge(hex('b'));
    let mut wrong = assertion(&asked);
    wrong.schema = "guard.presence-assertion.v2".to_owned();
    assert_eq!(wrong.answers(&asked, NOW), Err(PresenceError::Schema));
    let mut wrong = assertion(&asked);
    wrong.device_id = "device 1".to_owned();
    assert_eq!(wrong.answers(&asked, NOW), Err(PresenceError::Shape));
    let mut short = asked.clone();
    short.nonce = "1".repeat(63);
    let mut wrong = assertion(&short);
    wrong.nonce = short.nonce.clone();
    assert_eq!(wrong.answers(&short, NOW), Err(PresenceError::Shape));
    assert!(
        serde_json::from_value::<PresenceAssertionV1>(serde_json::json!({
            "schema": PRESENCE_ASSERTION_SCHEMA,
            "deviceId": "d", "requestId": "r", "purpose": "effect-answer",
            "subject": "b".repeat(64), "nonce": "1".repeat(64),
            "method": "platform-biometrics", "issuedAt": NOW, "expiresAt": NOW + 1,
            "signature": "s", "approved": true
        }))
        .is_err()
    );
}

#[test]
fn signing_bytes_cover_every_field_but_the_signature() {
    let asked = challenge(hex('b'));
    let base = assertion(&asked);
    let bytes = base.signing_bytes().unwrap();
    let mut resigned = base.clone();
    resigned.signature = "other".to_owned();
    assert_eq!(resigned.signing_bytes().unwrap(), bytes);
    let variants: [fn(&mut PresenceAssertionV1); 8] = [
        |a| a.device_id = "device-2".to_owned(),
        |a| a.request_id = "review-2".to_owned(),
        |a| a.purpose = PresencePurposeV1::MissionGrant,
        |a| a.subject = Sha256Hex::try_from("c".repeat(64)).unwrap(),
        |a| a.nonce = "2".repeat(64),
        |a| a.method = PresenceMethodV1::PairedDevice,
        |a| a.issued_at += 1,
        |a| a.expires_at += 1,
    ];
    for change in variants {
        let mut changed = base.clone();
        change(&mut changed);
        assert_ne!(changed.signing_bytes().unwrap(), bytes);
    }
}

#[test]
fn mission_grants_are_bounded_and_bind_every_term() {
    let grant = MissionGrantV1 {
        class: class("package.publish.registry"),
        target: hex('a'),
        uses: 1,
        expires_at: NOW + 3600,
    };
    assert_eq!(grant.check(NOW), Ok(()));
    let subject = grant.subject().unwrap();
    for (changed, code) in [
        (
            MissionGrantV1 {
                uses: 0,
                ..grant.clone()
            },
            "mission_grant_uses",
        ),
        (
            MissionGrantV1 {
                uses: MAX_GRANT_USES + 1,
                ..grant.clone()
            },
            "mission_grant_uses",
        ),
        (
            MissionGrantV1 {
                expires_at: NOW,
                ..grant.clone()
            },
            "mission_grant_expiry",
        ),
        (
            MissionGrantV1 {
                expires_at: NOW + MAX_GRANT_LIFETIME_SECS + 1,
                ..grant.clone()
            },
            "mission_grant_expiry",
        ),
        (
            MissionGrantV1 {
                class: EffectClassId::unknown(),
                ..grant.clone()
            },
            "mission_grant_unknown_class",
        ),
    ] {
        assert_eq!(changed.check(NOW), Err(code));
    }
    for changed in [
        MissionGrantV1 {
            uses: 2,
            ..grant.clone()
        },
        MissionGrantV1 {
            target: hex('b'),
            ..grant.clone()
        },
        MissionGrantV1 {
            expires_at: NOW + 3601,
            ..grant.clone()
        },
        MissionGrantV1 {
            class: class("package.publish.other"),
            ..grant.clone()
        },
    ] {
        assert_ne!(changed.subject().unwrap(), subject);
    }
    // A grant subject never equals an answer subject.
    let effect = binding("package.publish.registry", 'd');
    assert_ne!(
        subject,
        answer_subject(EffectChoiceV1::AlwaysAllow, &effect).unwrap()
    );
}

/// The same vector is pinned in the Gauntlet presence device's test, so a
/// device written outside this crate signs exactly these bytes.
#[test]
fn signing_bytes_match_the_shared_vector() {
    let assertion = PresenceAssertionV1 {
        schema: PRESENCE_ASSERTION_SCHEMA.to_owned(),
        device_id: "pd-vector".to_owned(),
        request_id: "req-1".to_owned(),
        purpose: PresencePurposeV1::EffectAnswer,
        subject: hex('c'),
        nonce: "d".repeat(64),
        method: PresenceMethodV1::SecurePasswordPrompt,
        issued_at: 100,
        expires_at: 160,
        signature: "ignored".to_owned(),
    };
    let expected = format!(
        "{{\"deviceId\":\"pd-vector\",\"domain\":\"guard.presence.v1\",\"expiresAt\":160,\
         \"issuedAt\":100,\"method\":\"secure-password-prompt\",\"nonce\":\"{}\",\
         \"purpose\":\"effect-answer\",\"requestId\":\"req-1\",\
         \"schema\":\"guard.presence-assertion.v1\",\"subject\":\"{}\"}}",
        "d".repeat(64),
        "c".repeat(64)
    );
    assert_eq!(
        String::from_utf8(assertion.signing_bytes().unwrap()).unwrap(),
        expected
    );
}
