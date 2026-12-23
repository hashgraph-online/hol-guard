use super::*;
use crate::request::parse_head;
use crate::response_frame::Framed;

fn whole(response: &[u8]) -> Option<Whole> {
    let mut framed = Framed::new(std::io::BufReader::new(response), false);
    read_whole(&mut framed, 1024)
}

#[test]
fn artifact_paths_name_npm_and_python_artifacts_only() {
    assert!(artifact("/left-pad/-/left-pad-1.3.0.tgz").is_some());
    assert!(artifact("/packages/aa/bb/example_lib-1.0-py3-none-any.whl").is_some());
    assert!(artifact("/npm/left-pad/-/left-pad-1.3.0.tgz").is_some());
    assert!(artifact("/left-pad").is_none());
    assert!(artifact("/simple/example-lib/").is_none());
}

#[test]
fn a_whole_response_keeps_its_bytes_and_its_body() {
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    let read = whole(response).unwrap();
    assert_eq!(read.raw, response);
    assert_eq!(read.body, b"hello");
    assert_eq!(read.status, Some(200));
    assert!(!read.coded);
    assert!(read.complete);
}

#[test]
fn a_chunked_body_is_hashed_without_its_framing() {
    let response =
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n2\r\nlo\r\n0\r\n\r\n";
    let read = whole(response).unwrap();
    assert_eq!(read.body, b"hello");
    assert_eq!(read.status, Some(200));
}

#[test]
fn a_coded_response_is_marked() {
    let read =
        whole(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 1\r\n\r\nx").unwrap();
    assert!(read.coded);
}

#[test]
fn a_response_past_the_limit_is_refused() {
    let mut response = b"HTTP/1.1 200 OK\r\nContent-Length: 2000\r\n\r\n".to_vec();
    response.extend(std::iter::repeat_n(b'a', 2000));
    assert!(whole(&response).is_none());
}

#[test]
fn an_artifact_is_asked_for_with_no_content_coding() {
    let head = parse_head(
        b"GET /left-pad/-/left-pad-1.3.0.tgz HTTP/1.1\r\nHost: registry.example.test\r\nAccept-Encoding: gzip\r\nUser-Agent: npm\r\n\r\n",
    )
    .unwrap();
    let artifact =
        String::from_utf8(outgoing_head(&head, "registry.example.test", true, None)).unwrap();
    assert!(artifact.contains("Accept-Encoding: identity\r\n"));
    assert!(!artifact.contains("gzip"));
    assert!(artifact.contains("User-Agent: npm\r\n"));
    let metadata =
        String::from_utf8(outgoing_head(&head, "registry.example.test", false, None)).unwrap();
    assert!(metadata.contains("gzip"));
}

#[test]
fn the_status_judged_is_the_one_the_framing_reader_saw() {
    // A bare-LF interim head: a split on CRLF alone would take the 100.
    let read = whole(
        b"HTTP/1.1 100 Continue\n\nHTTP/1.1 206 Partial Content\r\nContent-Length: 1\r\n\r\nx",
    )
    .unwrap();
    assert_eq!(read.status, Some(206));
}

#[test]
fn a_response_cut_short_is_not_complete() {
    let short = whole(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello").unwrap();
    assert_eq!(short.status, Some(200));
    assert!(!short.complete);
    let chunked = whole(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel").unwrap();
    assert!(!chunked.complete);
    let no_end =
        whole(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n").unwrap();
    assert!(!no_end.complete);
    let until_close = whole(b"HTTP/1.1 200 OK\r\n\r\nhello").unwrap();
    assert!(!until_close.complete);
    let cut_head = whole(b"HTTP/1.1 200 OK\r\nContent-Len").unwrap();
    assert_eq!(cut_head.status, None);
}

#[test]
fn an_artifact_is_asked_for_whole() {
    let head = parse_head(
        b"GET /left-pad/-/left-pad-1.3.0.tgz HTTP/1.1\r\nHost: registry.example.test\r\nRange: bytes=0-9\r\nIf-Range: \"tag\"\r\n\r\n",
    )
    .unwrap();
    let artifact =
        String::from_utf8(outgoing_head(&head, "registry.example.test", true, None)).unwrap();
    assert!(!artifact.to_ascii_lowercase().contains("range"));
    let metadata =
        String::from_utf8(outgoing_head(&head, "registry.example.test", false, None)).unwrap();
    assert!(metadata.contains("Range: bytes=0-9"));
}

#[test]
fn a_bodyless_answer_keeps_only_a_redirect_target() {
    let moved =
        String::from_utf8(bodyless(302, Some("https://mirror.example.test/a.tgz"))).unwrap();
    assert!(moved.starts_with("HTTP/1.1 302 "));
    assert!(moved.contains("Location: https://mirror.example.test/a.tgz\r\n"));
    assert!(moved.ends_with("Content-Length: 0\r\nConnection: close\r\n\r\n"));
    let miss = String::from_utf8(bodyless(404, Some("https://mirror.example.test/a.tgz"))).unwrap();
    assert!(!miss.contains("Location"));
}

#[test]
fn the_framer_keeps_the_final_heads_location() {
    let raw = b"HTTP/1.1 103 Early Hints\r\nLocation: /early\r\n\r\nHTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n";
    let whole = whole(raw).unwrap();
    assert_eq!(whole.status, Some(302));
    assert_eq!(whole.location.as_deref(), Some("/final"));
}

#[test]
fn a_redirect_keeps_its_location_whatever_its_body_holds() {
    let mut response =
        b"HTTP/1.1 302 Found\r\nLocation: https://files.example.test/a.tgz\r\nContent-Length: 4096\r\n\r\n"
            .to_vec();
    response.resize(response.len() + 4096, b'x');
    let read = whole(&response).unwrap();
    assert_eq!(read.status, Some(302));
    assert_eq!(
        read.location.as_deref(),
        Some("https://files.example.test/a.tgz")
    );
    assert!(read.body.is_empty());
    assert!(!read.complete);
}

#[test]
fn a_bound_registry_gets_its_placeholder_exchanged() {
    let host = crate::Host::parse("registry.example.test").unwrap();
    let mut exchanges = crate::exchange::Exchanges::default();
    let placeholder = exchanges
        .bind(
            host.clone(),
            zeroize::Zeroizing::new("synthetic-exchange-value-0002".to_owned()),
        )
        .unwrap();
    let raw = format!(
        "GET /left-pad/-/left-pad-1.3.0.tgz HTTP/1.1\r\nHost: registry.example.test\r\nAuthorization: Bearer {placeholder}\r\n\r\n"
    );
    let head = parse_head(raw.as_bytes()).unwrap();
    let out = outgoing_head(
        &head,
        "registry.example.test",
        true,
        Some((&exchanges, &host)),
    );
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("Authorization: Bearer synthetic-exchange-value-0002\r\n"));
    assert!(!out.contains(&placeholder));
    let plain =
        String::from_utf8(outgoing_head(&head, "registry.example.test", true, None)).unwrap();
    assert!(plain.contains(&placeholder));
}

#[test]
fn only_the_https_port_gets_the_exchange() {
    let host = crate::Host::parse("registry.example.test").unwrap();
    let mut exchanges = crate::exchange::Exchanges::default();
    exchanges
        .bind(
            host.clone(),
            zeroize::Zeroizing::new("synthetic-exchange-value-0002".to_owned()),
        )
        .unwrap();
    let at = |port| crate::host::Destination {
        host: host.clone(),
        port,
    };
    assert!(exchange_at(&exchanges, &at(443)).is_some());
    assert!(exchange_at(&exchanges, &at(8443)).is_none());
}

#[test]
fn a_lent_registry_artifact_sends_the_lent_authorization_and_none_of_the_box() {
    let raw = "GET /npm/private/widgets/-/widgets-1.0.0.tgz HTTP/1.1\r\nHost: registry.example.test\r\nAuthorization: Bearer synthetic-box-placeholder\r\nCookie: session=synthetic\r\nRange: bytes=0-3\r\nAccept-Encoding: gzip\r\nUser-Agent: npm\r\n\r\n";
    let head = parse_head(raw.as_bytes()).unwrap();
    let out = lent_outgoing_head(
        &head,
        "registry.example.test",
        true,
        Some("Bearer synthetic-lent-value"),
    );
    let out = String::from_utf8(out.to_vec()).unwrap();
    assert!(out.contains("Authorization: Bearer synthetic-lent-value\r\n"));
    assert_eq!(out.matches("Authorization:").count(), 1);
    assert!(!out.contains("synthetic-box-placeholder"));
    assert!(!out.to_ascii_lowercase().contains("cookie"));
    assert!(!out.to_ascii_lowercase().contains("range"));
    assert!(out.contains("Accept-Encoding: identity\r\n") && !out.contains("gzip"));
    assert!(out.contains("User-Agent: npm\r\n"));
    // With nothing lent for the path, the box's credential still never leaves.
    let bare = lent_outgoing_head(&head, "registry.example.test", true, None);
    assert!(!String::from_utf8(bare.to_vec())
        .unwrap()
        .contains("Authorization:"));
}
