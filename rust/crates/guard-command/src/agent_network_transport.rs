//! Single, managed-policy exchanges for the Registry Agent Cluster.

pub mod enrollment;
use enrollment::OwnerAuthorization;

use std::collections::BTreeMap;

use crate::egress_broker::{self, EgressClass};
use crate::guard_sync_transport::SyncHttpError;
use crate::supply_chain_package_eval::GuardSyncRequest;

#[derive(Clone, Copy)]
pub enum BrokerOperation<'a> {
    Quote {
        owner: OwnerAuthorization<'a>,
    },
    Register {
        owner: OwnerAuthorization<'a>,
    },
    RegistrationStatus {
        owner: OwnerAuthorization<'a>,
        runtime_id: &'a str,
    },
    StartPairing {
        owner: OwnerAuthorization<'a>,
    },
    RecipientInbox {
        owner: OwnerAuthorization<'a>,
    },
    Pair,
    MembershipInbox {
        token: &'a str,
        after: Option<&'a str>,
    },
    ContextInbox {
        token: &'a str,
        after: Option<&'a str>,
    },
    SendCiphertext {
        token: &'a str,
    },
    MembershipReceipt {
        token: &'a str,
        message_id: &'a str,
    },
    ContextReceipt {
        token: &'a str,
        message_id: &'a str,
    },
    Acknowledge {
        token: &'a str,
        message_id: &'a str,
    },
    ContextDisplayed {
        token: &'a str,
        message_id: &'a str,
    },
}

pub const MEMBERSHIP_CONVERSATION_ID: &str = "e34f4b83-b572-4b24-86d6-2d96b847399e";
pub const CONTEXT_CONVERSATION_ID: &str = "26d10227-3903-40cd-8c09-35b71e0bb79b";
pub const MEMBERSHIP_INBOX_LIMIT: usize = 8;

pub fn is_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

pub enum BrokerResponse {
    Accepted(Vec<u8>),
    Refused(u16),
    EnrollmentUnavailable,
    Unavailable,
}

/// Never retry a single-use exchange or follow a redirect carrying credentials.
pub fn request(operation: BrokerOperation<'_>, capability: &str, body: Vec<u8>) -> BrokerResponse {
    let mut headers = BTreeMap::from([
        ("Content-Type".to_owned(), "application/json".to_owned()),
        ("X-HOL-Network-Capability".to_owned(), capability.to_owned()),
    ]);
    let endpoint = match operation {
        BrokerOperation::Quote { owner }
        | BrokerOperation::Register { owner }
        | BrokerOperation::StartPairing { owner }
        | BrokerOperation::RecipientInbox { owner }
        | BrokerOperation::RegistrationStatus { owner, .. } => {
            let (path, method, payload) = match operation {
                BrokerOperation::Quote { .. } => ("runtimes/quote".to_owned(), "POST", Some(body)),
                BrokerOperation::Register { .. } => {
                    ("runtimes/register".to_owned(), "POST", Some(body))
                }
                BrokerOperation::StartPairing { .. } => {
                    ("connections".to_owned(), "POST", Some(body))
                }
                BrokerOperation::RecipientInbox { .. } => {
                    ("connections/recipient".to_owned(), "POST", Some(body))
                }
                BrokerOperation::RegistrationStatus { runtime_id, .. } if is_uuid(runtime_id) => {
                    (format!("runtimes/{runtime_id}/registration"), "GET", None)
                }
                _ => return BrokerResponse::Unavailable,
            };
            let url = format!("{}/{path}", enrollment::RESOURCE);
            if owner.headers(method, &url, &mut headers).is_none() {
                return BrokerResponse::Unavailable;
            }
            return exchange(url, method, headers, payload, 16 * 1024);
        }
        BrokerOperation::Pair => {
            headers.insert("X-HOL-Network-Relay-Address".to_owned(), "1".to_owned());
            "https://hol.org/registry/api/v1/agent-network/connections/pair"
        }
        BrokerOperation::MembershipInbox { token, after }
        | BrokerOperation::ContextInbox { token, after } => {
            let conversation_id = match operation {
                BrokerOperation::ContextInbox { .. } => CONTEXT_CONVERSATION_ID,
                _ => MEMBERSHIP_CONVERSATION_ID,
            };
            let mut url = format!(
                "https://hol.org/registry/api/v1/agent-network/envelopes?limit={MEMBERSHIP_INBOX_LIMIT}&conversation_id={conversation_id}"
            );
            if let Some(id) = after {
                if !is_uuid(id) {
                    return BrokerResponse::Unavailable;
                }
                url.push_str("&after=");
                url.push_str(id);
            }
            headers.insert("Authorization".to_owned(), format!("Bearer {token}"));
            return exchange(url, "GET", headers, None, 768 * 1024);
        }
        BrokerOperation::SendCiphertext { token } => {
            headers.insert("Authorization".to_owned(), format!("Bearer {token}"));
            "https://hol.org/registry/api/v1/agent-network/envelopes"
        }
        BrokerOperation::MembershipReceipt { token, message_id }
        | BrokerOperation::ContextReceipt { token, message_id } => {
            if !is_uuid(message_id) {
                return BrokerResponse::Unavailable;
            }
            headers.insert("Authorization".to_owned(), format!("Bearer {token}"));
            let suffix = match operation {
                BrokerOperation::ContextReceipt { .. } => "context-receipt",
                _ => "membership-receipt",
            };
            return exchange(
                format!(
                    "https://hol.org/registry/api/v1/agent-network/envelopes/{message_id}/{suffix}"
                ),
                "GET",
                headers,
                None,
                16 * 1024,
            );
        }
        BrokerOperation::Acknowledge { token, message_id }
        | BrokerOperation::ContextDisplayed { token, message_id } => {
            if !is_uuid(message_id) {
                return BrokerResponse::Unavailable;
            }
            headers.insert("Authorization".to_owned(), format!("Bearer {token}"));
            let suffix = if matches!(operation, BrokerOperation::ContextDisplayed { .. }) {
                "displayed"
            } else {
                "ack"
            };
            return exchange(
                format!(
                    "https://hol.org/registry/api/v1/agent-network/envelopes/{message_id}/{suffix}"
                ),
                "POST",
                headers,
                Some(body),
                16 * 1024,
            );
        }
    };
    exchange(endpoint.to_owned(), "POST", headers, Some(body), 16 * 1024)
}

/// Probe the public route before requesting sign-in. Never send a credential.
pub fn inbox_reachable() -> bool {
    let request = GuardSyncRequest {
        url: "https://hol.org/registry/api/v1/agent-runtimes/me".into(),
        method: "GET".into(),
        headers: BTreeMap::from([("Accept".into(), "application/json".into())]),
        ..Default::default()
    };
    let body = match egress_broker::exchange(EgressClass::Cloud, &request, 10.0, 0, 4096) {
        Err(SyncHttpError::Http {
            status: 401, body, ..
        }) => body,
        Ok(response) if response.status == 401 => response.body_bytes,
        _ => return false,
    };
    serde_json::from_slice::<serde_json::Value>(&body)
        .is_ok_and(|value| value["error"]["code"] == "AUTH_REQUIRED")
}

fn exchange(
    url: String,
    method: &str,
    headers: BTreeMap<String, String>,
    body: Option<Vec<u8>>,
    response_limit: u64,
) -> BrokerResponse {
    let request = GuardSyncRequest {
        url,
        method: method.to_owned(),
        headers,
        body,
        ..Default::default()
    };
    match egress_broker::exchange(EgressClass::Cloud, &request, 10.0, 0, response_limit) {
        Ok(response) if (200..300).contains(&response.status) => {
            BrokerResponse::Accepted(response.body_bytes)
        }
        Ok(response) => BrokerResponse::Refused(response.status),
        Err(SyncHttpError::Http { status, .. }) => BrokerResponse::Refused(status),
        Err(_) => BrokerResponse::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::egress_broker::EgressScope;

    #[test]
    fn broker_pair_uses_one_fixed_managed_exchange_without_redirects() {
        let scope = EgressScope::enter_in_process(&[], None).unwrap();
        assert!(matches!(
            request(BrokerOperation::Pair, "test-capability", b"{}".to_vec()),
            BrokerResponse::Unavailable
        ));
        let needs = scope.finish();
        assert_eq!(needs.len(), 1);
        let need = &needs[0];
        assert_eq!(
            need.url,
            "https://hol.org/registry/api/v1/agent-network/connections/pair"
        );
        assert_eq!(need.method, "POST");
        assert_eq!(need.max_redirects, 0);
        assert_eq!(need.headers["X-HOL-Network-Capability"], "test-capability");
        assert_eq!(need.headers["X-HOL-Network-Relay-Address"], "1");
        assert!(!need.headers.contains_key("X-API-Key"));
    }

    #[test]
    fn scoped_inbox_cursor_cannot_change_the_conversation_or_page_limit() {
        let token = "fixture-relay-grant";
        let id = "68294d43-217b-4e5b-8fac-1ef6759653a8";
        let scope = EgressScope::enter_in_process(&[], None).unwrap();
        let after = Some("bad&limit=100");
        let _ = request(
            BrokerOperation::ContextInbox { token, after },
            "test-capability",
            vec![],
        );
        assert!(scope.finish().is_empty());
        let after = Some(id);
        for (operation, lane) in [
            (
                BrokerOperation::MembershipInbox { token, after },
                MEMBERSHIP_CONVERSATION_ID,
            ),
            (
                BrokerOperation::ContextInbox { token, after },
                CONTEXT_CONVERSATION_ID,
            ),
        ] {
            let scope = EgressScope::enter_in_process(&[], None).unwrap();
            let _ = request(operation, "test-capability", vec![]);
            let needs = scope.finish();
            assert_eq!(needs.len(), 1);
            assert!(needs[0]
                .url
                .ends_with(&format!("?limit=8&conversation_id={lane}&after={id}")));
            assert_eq!(needs[0].method, "GET");
            assert_eq!(needs[0].max_redirects, 0);
        }
    }

    #[test]
    fn broker_display_only_uses_the_relay_bearer() {
        let id = "68294d43-217b-4e5b-8fac-1ef6759653a8";
        let cases = [(
            BrokerOperation::ContextDisplayed {
                token: "fixture-relay-grant",
                message_id: id,
            },
            format!("https://hol.org/registry/api/v1/agent-network/envelopes/{id}/displayed"),
            "POST",
            "Authorization",
            "Bearer fixture-relay-grant",
            "X-API-Key",
        )];
        for (operation, url, method, credential, value, excluded_credential) in cases {
            let scope = EgressScope::enter_in_process(&[], None).unwrap();
            assert!(matches!(
                request(operation, "test-capability", b"{}".to_vec()),
                BrokerResponse::Unavailable
            ));
            let needs = scope.finish();
            assert_eq!(needs.len(), 1);
            let need = &needs[0];
            assert_eq!(need.url, url);
            assert_eq!(need.method, method);
            assert_eq!(need.max_redirects, 0);
            assert_eq!(need.headers[credential], value);
            assert!(!need.headers.contains_key(excluded_credential));
        }
    }
}
