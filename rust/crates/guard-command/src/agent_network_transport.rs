//! Single, managed-policy exchanges for the Registry Agent Network.

use std::collections::BTreeMap;

use crate::egress_broker::{self, EgressClass};
use crate::guard_sync_transport::SyncHttpError;
use crate::supply_chain_package_eval::GuardSyncRequest;

#[derive(Clone, Copy)]
pub enum BrokerOperation<'a> {
    Quote {
        owner_key: &'a str,
    },
    Register {
        owner_key: &'a str,
    },
    RegistrationStatus {
        owner_key: &'a str,
        runtime_id: &'a str,
    },
    StartPairing {
        owner_key: &'a str,
    },
    Pair,
    MembershipInbox {
        token: &'a str,
    },
    ContextInbox {
        token: &'a str,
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
    Unavailable,
}

/// Never retry a single-use exchange or follow a redirect carrying credentials.
pub fn request(operation: BrokerOperation<'_>, capability: &str, body: Vec<u8>) -> BrokerResponse {
    let mut headers = BTreeMap::from([
        ("Content-Type".to_owned(), "application/json".to_owned()),
        ("X-HOL-Network-Capability".to_owned(), capability.to_owned()),
    ]);
    let endpoint = match operation {
        BrokerOperation::Quote { owner_key } => {
            headers.insert("X-API-Key".to_owned(), owner_key.to_owned());
            "https://hol.org/registry/api/v1/agent-network/runtimes/quote"
        }
        BrokerOperation::Register { owner_key } => {
            headers.insert("X-API-Key".to_owned(), owner_key.to_owned());
            "https://hol.org/registry/api/v1/agent-network/runtimes/register"
        }
        BrokerOperation::RegistrationStatus {
            owner_key,
            runtime_id,
        } => {
            if !is_uuid(runtime_id) {
                return BrokerResponse::Unavailable;
            }
            headers.insert("X-API-Key".to_owned(), owner_key.to_owned());
            return exchange(
                format!("https://hol.org/registry/api/v1/agent-network/runtimes/{runtime_id}/registration"),
                "GET",
                headers,
                None,
                16 * 1024,
            );
        }
        BrokerOperation::StartPairing { owner_key } => {
            headers.insert("X-API-Key".to_owned(), owner_key.to_owned());
            "https://hol.org/registry/api/v1/agent-network/connections"
        }
        BrokerOperation::Pair => {
            headers.insert("X-HOL-Network-Relay-Address".to_owned(), "1".to_owned());
            "https://hol.org/registry/api/v1/agent-network/connections/pair"
        }
        BrokerOperation::MembershipInbox { token } | BrokerOperation::ContextInbox { token } => {
            let conversation_id = match operation {
                BrokerOperation::ContextInbox { .. } => CONTEXT_CONVERSATION_ID,
                _ => MEMBERSHIP_CONVERSATION_ID,
            };
            headers.insert("Authorization".to_owned(), format!("Bearer {token}"));
            return exchange(
                format!(
                    "https://hol.org/registry/api/v1/agent-network/envelopes?limit={MEMBERSHIP_INBOX_LIMIT}&conversation_id={conversation_id}"
                ),
                "GET",
                headers,
                None,
                768 * 1024,
            );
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
    fn broker_registration_status_and_display_use_separate_credentials() {
        let id = "68294d43-217b-4e5b-8fac-1ef6759653a8";
        let cases = [
            (
                BrokerOperation::RegistrationStatus {
                    owner_key: "fixture-owner-key",
                    runtime_id: id,
                },
                format!("https://hol.org/registry/api/v1/agent-network/runtimes/{id}/registration"),
                "GET",
                "X-API-Key",
                "fixture-owner-key",
                "Authorization",
            ),
            (
                BrokerOperation::ContextDisplayed {
                    token: "fixture-relay-grant",
                    message_id: id,
                },
                format!("https://hol.org/registry/api/v1/agent-network/envelopes/{id}/displayed"),
                "POST",
                "Authorization",
                "Bearer fixture-relay-grant",
                "X-API-Key",
            ),
        ];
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
