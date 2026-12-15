use super::*;

const A: &str = "1111111111111111111111111111111111111111";
const B: &str = "2222222222222222222222222222222222222222";

fn body(lines: &[&str], pack: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for line in lines {
        write_pkt(&mut out, line.as_bytes());
    }
    out.extend_from_slice(b"0000");
    out.extend_from_slice(pack);
    out
}

#[test]
fn a_push_reads_its_updates_capabilities_and_pack() {
    let first = format!("{A} {B} refs/heads/main\0report-status side-band-64k agent=git/2\n");
    let second = format!("{ZERO_ID} {B} refs/heads/feature/item\n");
    let bytes = body(&[&first, &second], b"PACK-bytes");
    let push = read_push(&bytes).unwrap();
    assert_eq!(push.updates.len(), 2);
    assert_eq!(push.updates[0].name, "refs/heads/main");
    assert!(push.updates[1].creates());
    assert!(!push.updates[0].deletes());
    assert!(push.has("report-status"));
    assert!(push.has("side-band-64k"));
    assert_eq!(push.pack, b"PACK-bytes");
}

#[test]
fn a_malformed_push_is_refused() {
    for bad in [
        format!("{A} {B}\n"),
        format!("{A} {B} main\n"),
        format!("{A} {B} refs/heads/../main\n"),
        format!("{A} {B} refs/heads/main extra\n"),
        format!("{ZERO_ID} {ZERO_ID} refs/heads/main\n"),
        format!("{} {B} refs/heads/main\n", "G".repeat(40)),
    ] {
        assert!(read_push(&body(&[&bad], b"")).is_none(), "{bad:?}");
    }
    let good = format!("{A} {B} refs/heads/main\0report-status\n");
    // An update without a pack, or a pack that is not one.
    assert!(read_push(&body(&[&good], b"")).is_none());
    assert!(read_push(&body(&[&good], b"JUNK")).is_none());
    // An unknown capability, or the same ref twice.
    let odd = format!("{A} {B} refs/heads/main\0report-status no-such-thing\n");
    assert!(read_push(&body(&[&odd], b"PACK")).is_none());
    let again = format!("{A} {B} refs/heads/main\n");
    assert!(read_push(&body(&[&good, &again], b"PACK")).is_none());
    assert!(read_push(b"zzzz").is_none());
    assert!(read_push(b"").is_none());
}

#[test]
fn a_delete_only_push_has_no_pack() {
    let line = format!("{A} {ZERO_ID} refs/heads/old\0report-status\n");
    let bytes = body(&[&line], b"");
    let push = read_push(&bytes).unwrap();
    assert!(push.updates[0].deletes());
    assert!(push.pack.is_empty());
    assert!(read_push(&body(&[&line], b"PACK")).is_none());
}

#[test]
fn ref_names_follow_git_rules() {
    assert!(is_ref("refs/heads/feature/item"));
    assert!(is_ref("refs/tags/v1.0.0"));
    for bad in [
        "heads/main",
        "refs/heads/",
        "refs/heads/a..b",
        "refs/heads/a//b",
        "refs/heads/.hidden",
        "refs/heads/x.lock",
        "refs/heads/a@{1}",
        "refs/heads/a b",
        "refs/heads/a~1",
        "refs/heads/a.",
    ] {
        assert!(!is_ref(bad), "{bad}");
    }
    assert!(!is_ref(&format!("refs/heads/{}", "a".repeat(260))));
}

#[test]
fn a_refusal_names_every_ref_inside_the_side_band() {
    let first = format!("{A} {B} refs/heads/main\0report-status side-band-64k\n");
    let bytes = body(&[&first], b"PACK");
    let push = read_push(&bytes).unwrap();
    let report = refusal_report(&push, "held");
    // One band-1 packet carrying the report, then a flush.
    assert_eq!(report[4], 1);
    assert!(report.ends_with(b"0000"));
    let text = String::from_utf8_lossy(&report);
    assert!(text.contains("unpack ok\n"));
    assert!(text.contains("ng refs/heads/main held\n"));
}

#[test]
fn a_refusal_without_side_band_is_plain_pkt_lines() {
    let first = format!("{A} {B} refs/heads/main\0report-status\n");
    let bytes = body(&[&first], b"PACK");
    let report = refusal_report(&read_push(&bytes).unwrap(), "held");
    let mut expected = Vec::new();
    write_pkt(&mut expected, b"unpack ok\n");
    write_pkt(&mut expected, b"ng refs/heads/main held\n");
    expected.extend_from_slice(b"0000");
    assert_eq!(report, expected);
}

#[test]
fn an_advertisement_reads_refs_and_the_default_branch() {
    let mut bytes = Vec::new();
    write_pkt(&mut bytes, b"# service=git-upload-pack\n");
    bytes.extend_from_slice(b"0000");
    write_pkt(
        &mut bytes,
        format!("{A} HEAD\0multi_ack symref=HEAD:refs/heads/main agent=git/2\n").as_bytes(),
    );
    write_pkt(&mut bytes, format!("{A} refs/heads/main\n").as_bytes());
    write_pkt(&mut bytes, format!("{B} refs/tags/v1\n").as_bytes());
    bytes.extend_from_slice(b"0000");
    let advertised = read_advertisement(&bytes, "git-upload-pack").unwrap();
    assert_eq!(advertised.head.as_deref(), Some("refs/heads/main"));
    assert_eq!(advertised.get("refs/tags/v1"), Some(B));
    assert_eq!(advertised.head_id(), Some(A));
}

#[test]
fn an_empty_repository_advertises_nothing() {
    let mut bytes = Vec::new();
    write_pkt(
        &mut bytes,
        format!("{ZERO_ID} capabilities^{{}}\0report-status\n").as_bytes(),
    );
    bytes.extend_from_slice(b"0000");
    let advertised = read_advertisement(&bytes, "git-receive-pack").unwrap();
    assert!(advertised.refs.is_empty());
    assert_eq!(advertised.head_id(), None);
}

#[test]
fn a_want_request_lists_wants_then_haves() {
    let request = want_request(&[A.to_owned(), B.to_owned()], &[B.to_owned()]);
    let text = String::from_utf8_lossy(&request);
    let first = text.find(&format!("want {A} ofs-delta")).unwrap();
    let flush = text.find("0000").unwrap();
    let have = text.find(&format!("have {B}")).unwrap();
    assert!(first < flush && flush < have);
    assert!(text.ends_with("0009done\n"));
}

#[test]
fn the_acknowledgement_is_skipped_up_to_the_pack() {
    let mut reply = Vec::new();
    write_pkt(&mut reply, b"NAK\n");
    reply.extend_from_slice(b"PACK");
    let mut reader = &reply[..];
    assert!(skip_acknowledgement(&mut reader).is_some());
    assert_eq!(reader, b"PACK");
    let mut error = Vec::new();
    write_pkt(&mut error, b"ERR not our ref\n");
    assert!(skip_acknowledgement(&mut &error[..]).is_none());
    assert!(skip_acknowledgement(&mut &b"zz"[..]).is_none());
}

fn report(lines: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for line in lines {
        write_pkt(&mut out, line.as_bytes());
    }
    out.extend_from_slice(b"0000");
    out
}

#[test]
fn only_refs_the_report_accepts_count_as_updated() {
    let first = format!("{ZERO_ID} {A} refs/heads/main\0report-status\n");
    let second = format!("{ZERO_ID} {B} refs/heads/feature/item\n");
    let bytes = body(&[&first, &second], b"PACK-bytes");
    let push = read_push(&bytes).unwrap();
    let mixed = report(&[
        "unpack ok\n",
        "ok refs/heads/main\n",
        "ng refs/heads/feature/item pre-receive hook declined\n",
    ]);
    assert_eq!(accepted_refs(&push, &mixed), ["refs/heads/main"]);
    let unpack_failed = report(&["unpack index-pack failed\n", "ok refs/heads/main\n"]);
    assert!(accepted_refs(&push, &unpack_failed).is_empty());
    // A ref the remote rewrote does not hold the pushed tip.
    let rewritten = report(&[
        "unpack ok\n",
        "ok refs/heads/main\n",
        &format!("option new-oid {B}\n"),
        "ok refs/heads/feature/item\n",
    ]);
    assert_eq!(
        accepted_refs(&push, &rewritten),
        ["refs/heads/feature/item"]
    );
    assert!(accepted_refs(&push, b"not a report").is_empty());
    assert!(accepted_refs(&push, b"").is_empty());
}

#[test]
fn a_side_band_report_is_read_from_band_one() {
    let first = format!("{ZERO_ID} {A} refs/heads/main\0report-status side-band-64k\n");
    let bytes = body(&[&first], b"PACK-bytes");
    let push = read_push(&bytes).unwrap();
    let inner = report(&["unpack ok\n", "ok refs/heads/main\n"]);
    let mut banded = Vec::new();
    write_pkt(&mut banded, b"\x02remote: progress\n");
    let (one, two) = inner.split_at(7);
    for part in [one, two] {
        let mut payload = vec![1];
        payload.extend_from_slice(part);
        write_pkt(&mut banded, &payload);
    }
    banded.extend_from_slice(b"0000");
    assert_eq!(accepted_refs(&push, &banded), ["refs/heads/main"]);
    let mut fatal = Vec::new();
    write_pkt(&mut fatal, b"\x03remote: fatal\n");
    fatal.extend_from_slice(b"0000");
    assert!(accepted_refs(&push, &fatal).is_empty());
    // The refusal report the outbox writes reads back as accepting nothing.
    assert!(accepted_refs(&push, &refusal_report(&push, "held")).is_empty());
}
