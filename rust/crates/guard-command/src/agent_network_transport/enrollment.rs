//! Device-bound token exchange for owner operations. The paired access token
//! never travels to the registry, and no refresh credential is requested.
use super::{egress_broker, BrokerResponse, EgressClass, GuardSyncRequest, SyncHttpError};
use crate::guard_sync_transport::{
    dpop_nonce_from_http_error, form_urlencode_field, sign_guard_dpop_proof,
};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

pub const RESOURCE: &str = "https://hol.org/registry/api/v1/agent-network";
const ENDPOINT: &str = "https://hol.org/api/guard/oauth/token";
const RELEASE_ENDPOINT: &str = "https://hol.org/api/guard/clusters/release-capability";
const ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";

#[derive(Clone, Copy)]
pub struct DeviceKey<'a> {
    pub pem: &'a str,
    pub jwk: &'a Map<String, Value>,
}

#[derive(Clone, Copy)]
pub struct OwnerAuthorization<'a> {
    pub token: &'a str,
    pub key: DeviceKey<'a>,
    pub now: i64,
}

impl OwnerAuthorization<'_> {
    pub(super) fn headers(
        self,
        method: &str,
        url: &str,
        out: &mut BTreeMap<String, String>,
    ) -> Option<()> {
        let proof = self.key.sign(url, method, self.token, None, self.now)?;
        out.insert("Authorization".into(), format!("DPoP {}", self.token));
        out.insert("DPoP".into(), proof);
        Some(())
    }
}

pub fn release_capability(
    owner: OwnerAuthorization<'_>,
    package_version: &str,
    build_identity: &str,
) -> BrokerResponse {
    let mut headers = BTreeMap::from([
        ("Content-Type".into(), "application/json".into()),
        ("Accept".into(), "application/json".into()),
    ]);
    if owner
        .headers("POST", RELEASE_ENDPOINT, &mut headers)
        .is_none()
    {
        return BrokerResponse::Unavailable;
    }
    // Desktop embeds a native wheel. Use the verified wheel release record
    // shared by both entry points for this exact native build.
    let body = serde_json::json!({
        "package_version": package_version,
        "build_identity": build_identity,
        "artifact_family": "native-wheel",
        "release_target": env!("HOL_GUARD_RELEASE_TARGET"),
    });
    let request = GuardSyncRequest {
        url: RELEASE_ENDPOINT.into(),
        method: "POST".into(),
        headers,
        body: Some(body.to_string().into_bytes()),
        dpop_nonce: None,
        retry_context: None,
    };
    match egress_broker::exchange(EgressClass::Oauth, &request, 10.0, 0, 12 * 1024) {
        Ok(response) if response.status == 200 => BrokerResponse::Accepted(response.body_bytes),
        Ok(response) => BrokerResponse::Refused(response.status),
        Err(SyncHttpError::Http { status, .. }) => BrokerResponse::Refused(status),
        Err(_) => BrokerResponse::Unavailable,
    }
}

impl DeviceKey<'_> {
    pub(super) fn sign(
        &self,
        url: &str,
        method: &str,
        token: &str,
        nonce: Option<&str>,
        now: i64,
    ) -> Option<String> {
        if token.is_empty()
            || self.jwk.get("kty")?.as_str()? != "EC"
            || self.jwk.get("crv")?.as_str()? != "P-256"
        {
            return None;
        }
        let mut public = Map::new();
        for name in ["kty", "crv", "x", "y"] {
            public.insert(
                name.to_owned(),
                Value::String(self.jwk.get(name)?.as_str()?.to_owned()),
            );
        }
        sign_guard_dpop_proof(
            url,
            method,
            self.pem,
            &public,
            "ES256",
            Some(token),
            nonce,
            now,
        )
        .ok()
    }
}

fn token_request(subject: &str, proof: String, nonce: Option<&str>) -> GuardSyncRequest {
    let form = [
        form_urlencode_field(
            "grant_type",
            "urn:ietf:params:oauth:grant-type:token-exchange",
        ),
        form_urlencode_field("client_id", "guard-local-daemon"),
        form_urlencode_field("subject_token", subject),
        form_urlencode_field("subject_token_type", ACCESS_TOKEN),
        form_urlencode_field("resource", RESOURCE),
    ]
    .join("&");
    GuardSyncRequest {
        url: ENDPOINT.into(),
        method: "POST".into(),
        headers: BTreeMap::from([
            (
                "Content-Type".into(),
                "application/x-www-form-urlencoded".into(),
            ),
            ("Accept".into(), "application/json".into()),
            ("DPoP".into(), proof),
        ]),
        body: Some(form.into_bytes()),
        dpop_nonce: nonce.map(str::to_owned),
        retry_context: None,
    }
}

/// Only an explicit nonce challenge can trigger a second submission.
pub fn exchange(subject: &str, key: &DeviceKey<'_>, now: i64) -> BrokerResponse {
    let mut nonce: Option<String> = None;
    for attempt in 0..=3 {
        let Some(proof) = key.sign(ENDPOINT, "POST", subject, nonce.as_deref(), now) else {
            return BrokerResponse::Unavailable;
        };
        let request = token_request(subject, proof, nonce.as_deref());
        match egress_broker::exchange(EgressClass::Oauth, &request, 10.0, 0, 16 * 1024) {
            Ok(response) if response.status == 200 => {
                return BrokerResponse::Accepted(response.body_bytes)
            }
            Ok(response) => return BrokerResponse::Refused(response.status),
            Err(SyncHttpError::Http {
                status,
                headers,
                body,
            }) => {
                let parsed = serde_json::from_slice::<Value>(&body).ok();
                // A new sign-in cannot enable a resource the issuer does not offer.
                if status == 400
                    && parsed
                        .as_ref()
                        .is_some_and(|v| v["error"] == "invalid_target")
                {
                    return BrokerResponse::EnrollmentUnavailable;
                }
                let Some(next) = dpop_nonce_from_http_error(status, &headers, parsed.as_ref())
                else {
                    return BrokerResponse::Refused(status);
                };
                if attempt == 3 || next.len() > 512 || Some(&next) == nonce.as_ref() {
                    return BrokerResponse::Refused(status);
                }
                nonce = Some(next);
            }
            Err(_) => return BrokerResponse::Unavailable,
        }
    }
    BrokerResponse::Unavailable
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_network_transport::{request, BrokerOperation};
    use crate::egress_broker::EgressScope;
    use base64::{
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
        Engine,
    };
    use ring::{
        rand::SystemRandom,
        signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING},
    };
    use sha2::{Digest, Sha256};

    #[test]
    fn owner_proof_is_bound_to_the_selected_endpoint_and_token() {
        let rng = SystemRandom::new();
        let algorithm = &ECDSA_P256_SHA256_FIXED_SIGNING;
        let der = EcdsaKeyPair::generate_pkcs8(algorithm, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(algorithm, der.as_ref(), &rng).unwrap();
        let point = pair.public_key().as_ref();
        let jwk = serde_json::json!({
            "kty":"EC", "crv":"P-256", "x":URL_SAFE_NO_PAD.encode(&point[1..33]),
            "y":URL_SAFE_NO_PAD.encode(&point[33..]), "d":"must-never-leave"
        });
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----",
            STANDARD.encode(der.as_ref())
        );
        let key = DeviceKey {
            pem: &pem,
            jwk: jwk.as_object().unwrap(),
        };
        let scope = EgressScope::enter_in_process(&[], None).unwrap();
        let _ = exchange("cloud-subject", &key, 100);
        let token = "owner-access";
        let owner = OwnerAuthorization {
            token,
            key,
            now: 100,
        };
        let id = "68294d43-217b-4e5b-8fac-1ef6759653a8";
        let operations = [
            BrokerOperation::Quote { owner },
            BrokerOperation::Register { owner },
            BrokerOperation::StartPairing { owner },
            BrokerOperation::RegistrationStatus {
                owner,
                runtime_id: id,
            },
        ];
        let mut seen = std::collections::HashSet::new();
        let mut needs = scope.finish();
        assert_eq!(needs.len(), 1);
        assert_eq!(needs[0].class, "oauth");
        assert_eq!(needs[0].url, ENDPOINT);
        assert!(!needs[0].headers.contains_key("Authorization"));
        check_nonce_replay(&needs[0], &key);
        for operation in operations {
            let scope = EgressScope::enter_in_process(&[], None).unwrap();
            let _ = request(operation, "capability", b"{}".to_vec());
            let pending = scope.finish();
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].headers["Authorization"], "DPoP owner-access");
            assert!(pending[0].url.starts_with(RESOURCE));
            if matches!(operation, BrokerOperation::RegistrationStatus { .. }) {
                assert_eq!(pending[0].method, "GET");
                assert_eq!(
                    pending[0].url,
                    format!("{RESOURCE}/runtimes/{id}/registration")
                );
            }
            assert!(!pending[0]
                .body
                .as_deref()
                .unwrap_or("")
                .contains("cloud-subject"));
            needs.extend(pending);
        }
        for need in needs {
            assert_eq!(need.max_redirects, 0);
            assert!(!need.headers.contains_key("X-API-Key"));
            let parts: Vec<_> = need.headers["DPoP"].split('.').collect();
            let decode = |part| {
                serde_json::from_slice::<Value>(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
            };
            assert!(decode(parts[0])["jwk"].get("d").is_none());
            let claims = decode(parts[1]);
            assert_eq!(claims["htu"], need.url);
            assert_eq!(claims["htm"], need.method);
            let credential = if need.class == "oauth" {
                "cloud-subject"
            } else {
                token
            };
            assert_eq!(
                claims["ath"],
                URL_SAFE_NO_PAD.encode(Sha256::digest(credential))
            );
            assert!(seen.insert(claims["jti"].as_str().unwrap().to_owned()));
        }
    }

    fn check_nonce_replay(initial: &guard_contracts::EgressNeedV1, key: &DeviceKey<'_>) {
        use guard_contracts::{EgressOutcomeV1, EgressSuppliedV1};
        let challenge = |occurrence: u32, nonce: &str| EgressSuppliedV1 {
            class: initial.class.clone(),
            method: initial.method.clone(),
            url: initial.url.clone(),
            body_sha256: initial.body_sha256.clone(),
            occurrence,
            outcome: EgressOutcomeV1::Response {
                status: 401,
                headers: BTreeMap::from([("DPoP-Nonce".into(), nonce.into())]),
                body: Some(r#"{"error":"use_dpop_nonce"}"#.into()),
                body_file: None,
            },
        };
        let scope = EgressScope::enter_in_process(&[challenge(1, "first")], None).unwrap();
        let _ = exchange("cloud-subject", key, 100);
        let pending = scope.finish();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].occurrence, 2);
        assert_eq!(pending[0].body_sha256, initial.body_sha256);
        let payload = pending[0].headers["DPoP"].split('.').nth(1).unwrap();
        let claims: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
        assert_eq!(claims["nonce"], "first");
        for nonces in [&["same", "same"][..], &["one", "two", "three", "four"]] {
            let responses: Vec<_> = (1..).zip(nonces).map(|(i, n)| challenge(i, n)).collect();
            let scope = EgressScope::enter_in_process(&responses, None).unwrap();
            assert!(matches!(
                exchange("cloud-subject", key, 100),
                BrokerResponse::Refused(401)
            ));
            assert!(scope.finish().is_empty());
        }
    }

    #[test]
    fn fixed_resource_and_no_credential_overrides() {
        let subject = "pairing&resource=other+value";
        let request = token_request(subject, "proof".into(), None);
        assert_eq!(request.url, ENDPOINT);
        assert_eq!(request.method, "POST");
        assert_eq!(request.headers["DPoP"], "proof");
        assert!(!request.headers.contains_key("Authorization"));
        let body = request.body.unwrap();
        let fields = url::form_urlencoded::parse(&body).collect::<Vec<_>>();
        assert_eq!(fields.len(), 5);
        assert_eq!(fields[2].1, subject);
        assert_eq!(fields[4].1, RESOURCE);
    }
}
