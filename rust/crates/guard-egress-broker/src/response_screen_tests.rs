use std::io::BufReader;

use super::*;

const LENT: &[u8] = b"synthetic-lent-value-for-screen-0001";

fn known() -> KnownSecrets {
    let mut known = KnownSecrets::default();
    assert!(known.register(LENT));
    known
}

fn send(response: &[u8], checked: bool) -> (Vec<u8>, Result<(u64, bool), Refusal>) {
    let framed = Framed::new(BufReader::with_capacity(5, response), false);
    let mut out = Vec::new();
    let result = relay(framed, &mut out, &known(), checked, None::<fn(&[u8])>);
    (out, result)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[test]
fn a_lent_value_split_by_a_chunk_boundary_stops_before_its_first_byte() {
    let (first, second) = LENT.split_at(10);
    // A long chunk extension between the halves pushes the first half far
    // from the second on the wire; the body still joins them.
    let extension = "x".repeat(20 * 1024);
    let mut response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    response.extend_from_slice(format!("{:x}\r\nbefore-", 7 + first.len()).as_bytes());
    response.extend_from_slice(first);
    response.extend_from_slice(format!("\r\n{:x};{extension}\r\n", second.len()).as_bytes());
    response.extend_from_slice(second);
    response.extend_from_slice(b"\r\n0\r\n\r\n");
    for checked in [false, true] {
        let (out, result) = send(&response, checked);
        assert_eq!(result.map(|(_, stopped)| stopped), Ok(true));
        assert!(!contains(&out, first), "{checked}");
        assert!(!contains(&out, second), "{checked}");
    }
}

#[test]
fn a_response_without_a_lent_value_passes_byte_for_byte() {
    let responses: [&[u8]; 3] = [
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;e=1\r\nabc\r\n2\r\nde\r\n0\r\nTrailer: t\r\n\r\n",
        b"HTTP/1.1 200 OK\r\n\r\nuntil the remote closes",
    ];
    for response in responses {
        for checked in [false, true] {
            let (out, result) = send(response, checked);
            assert_eq!(result, Ok((response.len() as u64, false)));
            assert_eq!(out, response);
        }
    }
}

#[test]
fn a_body_whose_chunk_framing_breaks_is_cut_off_there() {
    let response =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\nzz\r\nanything";
    let (out, result) = send(response, false);
    assert_eq!(result.map(|(_, stopped)| stopped), Ok(false));
    assert!(!contains(&out, b"zz"));
    assert!(!contains(&out, b"anything"));
}

#[test]
fn the_learner_reads_a_whole_answer_that_passes_the_screen() {
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
    let framed = Framed::new(BufReader::new(&response[..]), false);
    let mut out = Vec::new();
    let mut seen = Vec::new();
    let result = relay(
        framed,
        &mut out,
        &known(),
        true,
        Some(|body: &[u8]| seen = body.to_vec()),
    );
    assert_eq!(result, Ok((response.len() as u64, false)));
    assert_eq!(seen, b"{}");
}
