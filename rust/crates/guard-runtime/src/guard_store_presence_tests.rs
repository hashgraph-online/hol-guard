use guard_contracts::{PresenceMethodV1, PRESENCE_ASSERTION_SCHEMA};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

use super::*;

const NOW: i64 = 1_800_000_000;
const AT: &str = "2027-01-15T08:00:00+00:00";

/// A synthetic device: a fresh P-256 key, as Desktop's would be.
pub(crate) struct Device {
    pair: EcdsaKeyPair,
    rng: SystemRandom,
}

impl Device {
    pub(crate) fn new() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        Self { pair, rng }
    }

    pub(crate) fn public_key(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.pair.public_key().as_ref())
    }

    pub(crate) fn sign(
        &self,
        device_id: &str,
        challenge: &PresenceChallengeV1,
        issued_at: i64,
    ) -> PresenceAssertionV1 {
        let mut assertion = PresenceAssertionV1 {
            schema: PRESENCE_ASSERTION_SCHEMA.to_owned(),
            device_id: device_id.to_owned(),
            request_id: challenge.request_id.clone(),
            purpose: challenge.purpose,
            subject: challenge.subject.clone(),
            nonce: challenge.nonce.clone(),
            method: PresenceMethodV1::PlatformBiometrics,
            issued_at,
            expires_at: issued_at + 60,
            signature: String::new(),
        };
        let signature = self
            .pair
            .sign(&self.rng, &assertion.signing_bytes().unwrap())
            .unwrap();
        assertion.signature = URL_SAFE_NO_PAD.encode(signature.as_ref());
        assertion
    }
}

fn subject(fill: char) -> Sha256Hex {
    Sha256Hex::try_from(fill.to_string().repeat(64)).unwrap()
}

fn open() -> Connection {
    Connection::open_in_memory().unwrap()
}

fn accept_now(
    connection: &Connection,
    assertion: &PresenceAssertionV1,
    subject: &Sha256Hex,
) -> Result<String, &'static str> {
    accept(
        connection,
        assertion,
        "review-1",
        PresencePurposeV1::EffectAnswer,
        subject,
        NOW + 1,
        AT,
    )
    .unwrap()
}

#[test]
fn a_pinned_device_answers_its_challenge_once() {
    let connection = open();
    let device = Device::new();
    assert!(!has_device(&connection).unwrap());
    let id = enroll(&connection, &device.public_key(), "Desktop", AT).unwrap();
    assert!(has_device(&connection).unwrap());
    let asked = issue(
        &connection,
        "review-1",
        PresencePurposeV1::EffectAnswer,
        subject('a'),
        NOW,
    )
    .unwrap();
    let signed = device.sign(&id, &asked, NOW);
    assert_eq!(
        accept_now(&connection, &signed, &subject('a')),
        Ok(id.clone())
    );
    // Replaying the same assertion finds no open challenge.
    assert_eq!(
        accept_now(&connection, &signed, &subject('a')),
        Err(CHALLENGE)
    );
}

#[test]
fn an_assertion_for_another_subject_request_or_purpose_is_refused_and_spends_nothing() {
    let connection = open();
    let device = Device::new();
    let id = enroll(&connection, &device.public_key(), "Desktop", AT).unwrap();
    let asked = issue(
        &connection,
        "review-1",
        PresencePurposeV1::EffectAnswer,
        subject('a'),
        NOW,
    )
    .unwrap();
    let signed = device.sign(&id, &asked, NOW);
    assert_eq!(
        accept_now(&connection, &signed, &subject('b')),
        Err("presence_mismatch")
    );
    let other_request = accept(
        &connection,
        &signed,
        "review-2",
        PresencePurposeV1::EffectAnswer,
        &subject('a'),
        NOW + 1,
        AT,
    )
    .unwrap();
    assert_eq!(other_request, Err("presence_mismatch"));
    let other_purpose = accept(
        &connection,
        &signed,
        "review-1",
        PresencePurposeV1::MissionGrant,
        &subject('a'),
        NOW + 1,
        AT,
    )
    .unwrap();
    assert_eq!(other_purpose, Err("presence_mismatch"));
    // The challenge is still open for the real answer.
    assert_eq!(accept_now(&connection, &signed, &subject('a')), Ok(id));
}

#[test]
fn a_forged_or_unpinned_signature_is_refused() {
    let connection = open();
    let device = Device::new();
    let intruder = Device::new();
    let id = enroll(&connection, &device.public_key(), "Desktop", AT).unwrap();
    let asked = issue(
        &connection,
        "review-1",
        PresencePurposeV1::EffectAnswer,
        subject('a'),
        NOW,
    )
    .unwrap();
    // Signed by a key nobody pinned, under the pinned device's id.
    let forged = intruder.sign(&id, &asked, NOW);
    assert_eq!(
        accept_now(&connection, &forged, &subject('a')),
        Err(SIGNATURE)
    );
    // Signed by the pinned key, then edited.
    let mut edited = device.sign(&id, &asked, NOW);
    edited.method = PresenceMethodV1::PairedDevice;
    assert_eq!(
        accept_now(&connection, &edited, &subject('a')),
        Err(SIGNATURE)
    );
    // An id that was never pinned.
    let unknown = intruder.sign("pd-0000", &asked, NOW);
    assert_eq!(
        accept_now(&connection, &unknown, &subject('a')),
        Err(DEVICE)
    );
    // The last unrevoked device is kept: with none, nothing could answer.
    assert!(matches!(
        revoke(&connection, &id, AT),
        Err(StoreError::Invalid(code)) if code == LAST_DEVICE
    ));
    // A revoked device, once a replacement is pinned.
    enroll(&connection, &Device::new().public_key(), "Phone", AT).unwrap();
    assert!(revoke(&connection, &id, AT).unwrap());
    let revoked = device.sign(&id, &asked, NOW);
    assert_eq!(
        accept_now(&connection, &revoked, &subject('a')),
        Err(DEVICE)
    );
    assert!(has_device(&connection).unwrap() && ever_pinned(&connection).unwrap());
}

#[test]
fn an_expired_challenge_or_assertion_is_refused() {
    let connection = open();
    let device = Device::new();
    let id = enroll(&connection, &device.public_key(), "Desktop", AT).unwrap();
    let asked = issue(
        &connection,
        "review-1",
        PresencePurposeV1::EffectAnswer,
        subject('a'),
        NOW,
    )
    .unwrap();
    let late = NOW + CHALLENGE_TTL_SECS;
    let check = |signed: &PresenceAssertionV1, at: i64| {
        accept(
            &connection,
            signed,
            "review-1",
            PresencePurposeV1::EffectAnswer,
            &subject('a'),
            at,
            AT,
        )
        .unwrap()
    };
    // Signed near the end, so it would outlive the challenge.
    assert_eq!(
        check(&device.sign(&id, &asked, late - 10), late - 5),
        Err("presence_lifetime")
    );
    // Signed in time, presented after both expired.
    assert_eq!(
        check(&device.sign(&id, &asked, NOW + 100), late),
        Err("presence_expired")
    );
}

#[test]
fn enrollment_takes_only_an_uncompressed_p256_point_and_a_plain_label() {
    let connection = open();
    let device = Device::new();
    let key = device.public_key();
    let compressed = URL_SAFE_NO_PAD.encode([2_u8; 33]);
    assert!(matches!(
        enroll(&connection, &compressed, "Desktop", AT),
        Err(StoreError::Invalid("presence_device_key"))
    ));
    assert!(matches!(
        enroll(&connection, "not base64!", "Desktop", AT),
        Err(StoreError::Invalid("presence_device_key"))
    ));
    assert!(matches!(
        enroll(&connection, &key, "", AT),
        Err(StoreError::Invalid("presence_device_label"))
    ));
    assert!(matches!(
        enroll(&connection, &key, "line\nbreak", AT),
        Err(StoreError::Invalid("presence_device_label"))
    ));
    let id = enroll(&connection, &key, "Desktop", AT).unwrap();
    let listed = devices(&connection).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["deviceId"], json!(id));
    // The list never carries the key.
    assert!(listed[0].get("publicKey").is_none());
}

#[test]
fn a_point_off_the_curve_is_never_pinned() {
    let connection = open();
    let mut point = vec![0x04];
    point.extend([0x01; 64]);
    let off_curve = URL_SAFE_NO_PAD.encode(&point);
    assert!(enroll(&connection, &off_curve, "Desktop", AT).is_err());
    let mut flipped = URL_SAFE_NO_PAD.decode(Device::new().public_key()).unwrap();
    flipped[64] ^= 0x01;
    let flipped = URL_SAFE_NO_PAD.encode(&flipped);
    assert!(enroll(&connection, &flipped, "Desktop", AT).is_err());
    assert!(enroll(&connection, &Device::new().public_key(), "Desktop", AT).is_ok());
}
