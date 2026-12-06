use std::collections::BTreeMap;

use super::*;

fn refusal(status: u16, body: &str) -> FetchError {
    http_failure(&SyncHttpFailure {
        status,
        headers: BTreeMap::new(),
        body: body.as_bytes().to_vec(),
    })
}

#[test]
fn outages_are_retryable_and_other_transport_failures_are_not() {
    for text in [
        format!("io: {}", std::io::ErrorKind::ConnectionRefused),
        format!("io: {}", std::io::ErrorKind::ConnectionReset),
        format!("io: {}", std::io::ErrorKind::TimedOut),
        "io: ConnectionRefused".to_owned(),
        "host not found".to_owned(),
        "timeout: 20s".to_owned(),
    ] {
        let text = text.as_str();
        assert!(
            guard_command::guard_sync_transport::is_network_outage_reason(text),
            "{text}"
        );
        assert_eq!(
            transport_failure(&EvalError::Internal(text.to_owned())),
            SyncError::NotAvailable {
                message: GUARD_CLOUD_UNREACHABLE_MESSAGE.to_owned(),
                retryable: true,
            }
        );
    }
    for text in [
        "tls",
        "io: permission denied",
        "io: PermissionDenied",
        "transport",
        "response too large",
    ] {
        assert!(
            !guard_command::guard_sync_transport::is_network_outage_reason(text),
            "{text}"
        );
    }
    assert_eq!(
        transport_failure(&EvalError::Internal("tls".to_owned())),
        SyncError::Failed("Guard sync failed: tls".to_owned())
    );
    assert_eq!(
        transport_failure(&EvalError::Internal("  ".to_owned())),
        SyncError::Failed(
            "Guard sync failed because the remote endpoint could not be reached.".to_owned()
        )
    );
}

#[test]
fn a_plan_that_turned_sync_off_is_not_available() {
    let FetchError::Sync(SyncError::NotAvailable { message, retryable }) = refusal(
        403,
        r#"{"error":"Sync is off for this plan.","syncEnabled":false}"#,
    ) else {
        panic!("a disabled plan is not available");
    };
    assert_eq!(message, "Sync is off for this plan.");
    assert!(!retryable);
}

#[test]
fn an_unavailable_cloud_is_retryable() {
    assert!(matches!(
        refusal(503, ""),
        FetchError::Sync(SyncError::NotAvailable {
            retryable: true,
            ..
        })
    ));
}

#[test]
fn an_empty_successful_bundle_reports_status_and_size() {
    let Err(FetchError::Sync(SyncError::Failed(message))) = parse_bundle_response(200, &[]) else {
        panic!("an empty bundle should fail with its response details");
    };
    assert_eq!(
        message,
        "Guard Cloud returned an unreadable supply-chain bundle (HTTP 200, 0 bytes)."
    );
}

#[test]
fn a_non_json_successful_bundle_reports_status_and_size() {
    let body = b"not-json";
    let Err(FetchError::Sync(SyncError::Failed(message))) = parse_bundle_response(200, body) else {
        panic!("a non-JSON bundle should fail with its response details");
    };
    assert_eq!(
        message,
        "Guard Cloud returned an unreadable supply-chain bundle (HTTP 200, 8 bytes)."
    );
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

#[test]
fn a_gzip_compressed_bundle_is_read() {
    let body = gzip(br#"{"bundleVersion":"v1","partitions":[]}"#);
    let Ok(payload) = parse_bundle_response(200, &body) else {
        panic!("a gzip-compressed bundle should be inflated and parsed");
    };
    assert_eq!(payload["bundleVersion"], "v1");
}

#[test]
fn a_gzip_bundle_split_across_members_is_read_whole() {
    let mut body = gzip(br#"{"bundleVersion":"#);
    body.extend(gzip(br#""v1","partitions":[]}"#));
    let Ok(payload) = parse_bundle_response(200, &body) else {
        panic!("every gzip member should be inflated");
    };
    assert_eq!(payload["bundleVersion"], "v1");
}

#[test]
fn a_gzip_body_that_is_not_json_or_is_truncated_stays_unreadable() {
    let not_json = gzip(b"<html>not a bundle</html>");
    let mut truncated = gzip(br#"{"bundleVersion":"v1"}"#);
    truncated.truncate(truncated.len() / 2);
    for body in [not_json, truncated] {
        let Err(FetchError::Sync(SyncError::Failed(message))) = parse_bundle_response(200, &body)
        else {
            panic!("an unreadable gzip body should fail");
        };
        assert_eq!(
            message,
            format!(
                "Guard Cloud returned an unreadable supply-chain bundle (HTTP 200, {} bytes).",
                body.len()
            )
        );
    }
}

#[test]
fn a_gzip_body_that_inflates_past_the_cap_is_refused() {
    let body = gzip(&vec![b' '; (super::MAX_INFLATED_BUNDLE_BYTES + 2) as usize]);
    assert!(super::inflate_gzip_body(&body).is_none());
}

#[test]
fn a_refused_token_can_be_refreshed() {
    assert!(matches!(refusal(401, ""), FetchError::Unauthorized(_)));
}

#[test]
fn a_server_error_fails_the_sync() {
    assert!(matches!(
        refusal(500, ""),
        FetchError::Sync(SyncError::Failed(_))
    ));
}

#[test]
fn an_unauthorized_fetch_fails_once_it_reaches_the_caller() {
    assert_eq!(
        SyncError::from(FetchError::Unauthorized("refused".to_owned())),
        SyncError::Failed("refused".to_owned())
    );
}

#[test]
fn a_refresh_that_cannot_reach_guard_cloud_is_a_retryable_outage() {
    let unreachable = EvalError::Internal(format!(
        "{} io: {}",
        gst::OAUTH_REFRESH_UNREACHABLE,
        std::io::ErrorKind::ConnectionRefused
    ));
    assert_eq!(
        auth_error(unreachable),
        SyncError::NotAvailable {
            message: GUARD_CLOUD_UNREACHABLE_MESSAGE.to_owned(),
            retryable: true,
        }
    );
    assert_eq!(
        auth_error(EvalError::Validation("reconnect".to_owned())),
        SyncError::AuthExpired("reconnect".to_owned())
    );
    assert_eq!(
        auth_error(EvalError::Internal("tls: bad certificate".to_owned())),
        SyncError::Failed("tls: bad certificate".to_owned())
    );
}
