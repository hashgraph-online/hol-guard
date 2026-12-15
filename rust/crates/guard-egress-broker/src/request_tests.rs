use super::*;

fn head(text: &str) -> Result<Head, Refusal> {
    parse_head(text.as_bytes())
}

#[test]
fn connect_head_parses() {
    let parsed = head(
        "CONNECT code.example.test:443 HTTP/1.1\r\nHost: code.example.test:443\r\nProxy-Authorization: Basic abc\r\n\r\n",
    )
    .unwrap();
    assert_eq!(parsed.method, "CONNECT");
    assert_eq!(parsed.target, "code.example.test:443");
    assert_eq!(parsed.version, Version::Http11);
    assert_eq!(
        parsed.single("proxy-authorization").unwrap(),
        Some("Basic abc")
    );
}

#[test]
fn read_head_returns_the_bytes_after_the_head() {
    let mut input: &[u8] =
        b"GET http://docs.example.test/a HTTP/1.1\r\nHost: docs.example.test\r\n\r\nextra";
    let (parsed, rest) = read_head(&mut input).unwrap();
    assert_eq!(parsed.target, "http://docs.example.test/a");
    assert_eq!(rest, b"extra");
}

#[test]
fn an_unterminated_or_oversize_head_is_refused() {
    let mut short: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\n";
    assert_eq!(read_head(&mut short).unwrap_err(), Refusal::BadRequest);
    let big = format!("GET / HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(MAX_HEAD));
    let mut big = big.as_bytes();
    assert_eq!(read_head(&mut big).unwrap_err(), Refusal::BadRequest);
}

#[test]
fn ambiguous_heads_are_refused() {
    for text in [
        "GET / HTTP/1.1\r\n Folded: yes\r\n\r\n",
        "GET / HTTP/1.1\r\nBad Name: x\r\n\r\n",
        "GET / HTTP/1.1\r\nX: a\nInjected: b\r\n\r\n",
        "GET /a b HTTP/1.1\r\n\r\n",
        "get / HTTP/1.1\r\n\r\n",
        "GET / HTTP/2\r\n\r\n",
        "GET / HTTP/1.1\r\nNoColon\r\n\r\n",
        "GET /\u{7f} HTTP/1.1\r\n\r\n",
    ] {
        assert_eq!(head(text).unwrap_err(), Refusal::BadRequest, "{text:?}");
    }
}

#[test]
fn too_many_headers_are_refused() {
    let mut text = String::from("GET / HTTP/1.1\r\n");
    for index in 0..=MAX_HEADERS {
        text.push_str(&format!("X-{index}: v\r\n"));
    }
    text.push_str("\r\n");
    assert_eq!(head(&text).unwrap_err(), Refusal::BadRequest);
}

#[test]
fn body_detection_refuses_smuggling_shapes() {
    let body = |extra: &str| {
        head(&format!("POST / HTTP/1.1\r\n{extra}\r\n"))
            .unwrap()
            .has_body()
    };
    assert_eq!(body(""), Ok(false));
    assert_eq!(body("Content-Length: 0\r\n"), Ok(false));
    assert_eq!(body("Content-Length: 5\r\n"), Ok(true));
    assert_eq!(body("Transfer-Encoding: chunked\r\n"), Ok(true));
    assert_eq!(
        body("Transfer-Encoding: chunked\r\nContent-Length: 0\r\n"),
        Err(Refusal::BadRequest)
    );
    assert_eq!(
        body("Content-Length: 0\r\nContent-Length: 0\r\n"),
        Err(Refusal::BadRequest)
    );
    assert_eq!(body("Content-Length: -1\r\n"), Err(Refusal::BadRequest));
    assert_eq!(body("Content-Length: 1e3\r\n"), Err(Refusal::BadRequest));
}

#[test]
fn forwarded_headers_drop_hop_by_hop_and_proxy_headers() {
    let parsed = head(
        "GET / HTTP/1.1\r\nHost: a.example.test\r\nConnection: keep-alive, X-Secret-Hop\r\nX-Secret-Hop: 1\r\nProxy-Authorization: Basic abc\r\nKeep-Alive: 5\r\nAccept: */*\r\n\r\n",
    )
    .unwrap();
    let names: Vec<_> = parsed
        .forwarded_headers()
        .into_iter()
        .map(|(name, value)| format!("{name}: {value}"))
        .collect();
    assert_eq!(
        names,
        vec!["Host: a.example.test", "Accept: */*", "Connection: close"]
    );
}
