use std::io::Write;

use super::*;
use crate::request::parse_head;
use crate::response_screen::checked_heads;
use crate::response_screen::MAX_RESPONSE_HEADS;

const SECRET: &[u8] = b"synthetic-lent-secret-value";

fn head(text: &str) -> Head {
    parse_head(text.as_bytes()).unwrap()
}

fn known() -> KnownSecrets {
    let mut known = KnownSecrets::default();
    assert!(known.register(SECRET));
    known
}

#[test]
fn a_lent_head_drops_the_box_credentials_and_framing() {
    let head = head(
        "POST /example-org/app.git/git-upload-pack HTTP/1.1\r\nHost: elsewhere.example.test\r\n\
         Authorization: Basic Ym94OmJveA==\r\nCookie: a=b\r\nTransfer-Encoding: chunked\r\n\
         Expect: 100-continue\r\nGit-Protocol: version=2\r\nProxy-Connection: keep-alive\r\n\r\n",
    );
    let out = lent_head(
        &head,
        &Outgoing {
            host: "code.example.test",
            authorization: Some("Basic bGVudA=="),
            length: Some(12),
            strip_credentials: true,
            identity: false,
            signing: false,
            added: &[],
            exchange: None,
        },
    );
    let text = String::from_utf8(out.to_vec()).unwrap();
    assert!(text.starts_with(
        "POST /example-org/app.git/git-upload-pack HTTP/1.1\r\nHost: code.example.test\r\n"
    ));
    assert!(text.contains("Git-Protocol: version=2\r\n"));
    assert!(text.contains("Authorization: Basic bGVudA==\r\n"));
    assert!(text.contains("Content-Length: 12\r\n"));
    assert!(text.ends_with("\r\n\r\n"));
    for gone in [
        "Ym94OmJveA==",
        "Cookie",
        "Transfer-Encoding",
        "Expect",
        "elsewhere",
        "Proxy-",
    ] {
        assert!(!text.contains(gone), "{gone}");
    }
    assert_eq!(text.matches("Authorization").count(), 1);
}

#[test]
fn a_passed_head_keeps_what_the_box_sent() {
    let head = head("GET /example-org/app HTTP/1.1\r\nHost: code.example.test\r\nAuthorization: Bearer box-own\r\n\r\n");
    let text = String::from_utf8(
        lent_head(
            &head,
            &Outgoing {
                host: "code.example.test",
                authorization: None,
                length: None,
                strip_credentials: false,
                identity: false,
                signing: false,
                added: &[],
                exchange: None,
            },
        )
        .to_vec(),
    )
    .unwrap();
    assert!(text.contains("Authorization: Bearer box-own\r\n"));
    assert!(!text.contains("Content-Length"));
}

#[test]
fn a_chunked_body_is_read_whole_across_the_head_boundary() {
    let head =
        head("POST /x HTTP/1.1\r\nHost: h.example.test\r\nTransfer-Encoding: chunked\r\n\r\n");
    let rest = b"5\r\nhel";
    let mut more: &[u8] = b"lo\r\n6;ext=1\r\n world\r\n0\r\nTrailer: 1\r\n\r\nNEXT";
    let body = read_body(&head, true, rest, &mut more).unwrap();
    assert_eq!(body, b"hello world");
}

#[test]
fn a_length_body_is_read_exactly() {
    let head = head("POST /x HTTP/1.1\r\nHost: h.example.test\r\nContent-Length: 4\r\n\r\n");
    let mut more: &[u8] = b"taEXTRA";
    assert_eq!(read_body(&head, true, b"da", &mut more).unwrap(), b"data");
    let mut short: &[u8] = b"";
    assert_eq!(
        read_body(&head, true, b"da", &mut short),
        Err(Refusal::BadRequest)
    );
}

#[test]
fn a_chunked_body_is_bounded_by_its_wire_bytes_too() {
    // One-byte chunks with long extensions stay far below MAX_BODY in
    // payload while their framing runs past the wire budget.
    let chunk = format!("1;{}\r\nx\r\n", "e".repeat(MAX_LINE - 2));
    let count = MAX_CHUNKED_WIRE / chunk.len() + 1;
    let wire = chunk.repeat(count) + "0\r\n\r\n";
    let chunked =
        head("POST /x HTTP/1.1\r\nHost: h.example.test\r\nTransfer-Encoding: chunked\r\n\r\n");
    let mut source = wire.as_bytes();
    assert_eq!(
        read_body(&chunked, true, b"", &mut source),
        Err(Refusal::RequestBody)
    );
    let mut ordinary: &[u8] = b"4;name=value\r\ndata\r\n0\r\nTrailer: t\r\n\r\n";
    assert_eq!(
        read_body(&chunked, true, b"", &mut ordinary).unwrap(),
        b"data"
    );
}

#[test]
fn a_lent_response_in_a_coding_the_screen_cannot_read_is_refused() {
    let read = |text: &str| checked_heads(&mut text.as_bytes());
    let plain = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    assert_eq!(
        read(plain).unwrap(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n"
    );
    assert!(read("HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\n\r\n").is_ok());
    assert!(read("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n").is_ok());
    for refused in [
        "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n",
        "HTTP/1.1 200 OK\r\ncontent-encoding: identity, br\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
        // A coding named on the final head after an interim one.
        "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Encoding: zstd\r\n\r\n",
        // A head that never ends.
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n",
    ] {
        assert_eq!(read(refused), Err(Refusal::Upstream), "{refused}");
    }
    let long = format!(
        "HTTP/1.1 200 OK\r\nX: {}\r\n\r\n",
        "v".repeat(MAX_RESPONSE_HEADS)
    );
    assert_eq!(read(&long), Err(Refusal::Upstream));
}

#[test]
fn bodies_the_route_cannot_bound_or_frame_are_refused() {
    let big = head(&format!(
        "POST /x HTTP/1.1\r\nHost: h.example.test\r\nContent-Length: {}\r\n\r\n",
        MAX_BODY + 1
    ));
    let mut empty: &[u8] = b"";
    assert_eq!(
        read_body(&big, true, b"", &mut empty),
        Err(Refusal::RequestBody)
    );
    let framed = head(
        "POST /x HTTP/1.1\r\nHost: h.example.test\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
    );
    assert_eq!(
        read_body(&framed, true, b"", &mut empty),
        Err(Refusal::RequestBody)
    );
    let chunked =
        head("POST /x HTTP/1.1\r\nHost: h.example.test\r\nTransfer-Encoding: chunked\r\n\r\n");
    let mut oversize: &[u8] = b"FFFFFFFF\r\n";
    assert_eq!(
        read_body(&chunked, true, b"", &mut oversize),
        Err(Refusal::RequestBody)
    );
    let mut bad: &[u8] = b"zz\r\n";
    assert_eq!(
        read_body(&chunked, true, b"", &mut bad),
        Err(Refusal::BadRequest)
    );
}

#[test]
fn the_filter_reads_plain_and_gzip_bodies() {
    let known = known();
    let plain = head("POST /x HTTP/1.1\r\nHost: h.example.test\r\nContent-Length: 1\r\n\r\n");
    let mut body = b"0032have 0123456789abcdef\n".repeat(40);
    body.extend_from_slice(b"0032want ");
    body.extend_from_slice(SECRET);
    assert_eq!(body_carries(&known, &plain, &body), Ok(true));
    assert_eq!(body_carries(&known, &plain, b"0032want abc"), Ok(false));

    let gzip = head("POST /x HTTP/1.1\r\nHost: h.example.test\r\nContent-Encoding: gzip\r\nContent-Length: 1\r\n\r\n");
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&body).unwrap();
    let compressed = encoder.finish().unwrap();
    assert!(!known.found_in(&compressed));
    assert_eq!(body_carries(&known, &gzip, &compressed), Ok(true));
    let mut clean = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    clean.write_all(b"0032want abc").unwrap();
    assert_eq!(
        body_carries(&known, &gzip, &clean.finish().unwrap()),
        Ok(false)
    );
    assert_eq!(
        body_carries(&known, &gzip, b"not gzip"),
        Err(Refusal::RequestBody)
    );

    let brotli = head("POST /x HTTP/1.1\r\nHost: h.example.test\r\nContent-Encoding: br\r\nContent-Length: 1\r\n\r\n");
    assert_eq!(
        body_carries(&known, &brotli, b"x"),
        Err(Refusal::RequestBody)
    );
}
