use super::*;

fn words(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

fn wire(input: &[u8], stages: &[&[&str]]) -> Request {
    Request {
        schema: SCHEMA.to_owned(),
        input: Base64::encode_string(input),
        stages: stages.iter().map(|row| words(row)).collect(),
    }
}

fn decoded(answer: &Value) -> Vec<u8> {
    Base64::decode_vec(answer["stdout"].as_str().unwrap()).unwrap()
}

#[test]
fn crlf_unicode_and_surrogateescaped_bytes_are_kept_exactly() {
    let input = b"a\r\nb\rc\xc2\x85d\xe2\x80\xa8e\x0bf\x1cg\xff\nh";
    let answer = run(wire(input, &[&["tail", "3"], &["head", "2"]])).unwrap();
    assert_eq!(decoded(&answer), b"f\x1cg\xff\n");
    assert_eq!(answer["status"], 0);
    assert_eq!(
        decoded(&run(wire(b"h\xc3\xa9llo", &[&["head", "-c", "2"]])).unwrap()),
        b"h\xc3"
    );
    assert_eq!(
        decoded(&run(wire(b"h\xc3\xa9llo", &[&["tail", "0"]])).unwrap()),
        b""
    );
    assert_eq!(
        decoded(&run(wire(b"one\ntwo\n", &[&["tail", "100"]])).unwrap()),
        b"one\ntwo\n"
    );
}

#[test]
fn wire_checks_every_stage_before_any_matcher() {
    for stages in [
        vec![&["grep", "fixture", "/etc/hosts"][..], &["tail", "1"][..]],
        vec![&["grep", "-f", "fixture"][..]],
        vec![&["grep", "fixture"][..], &["grep", "again"][..]],
        vec![&["sed", "-i", "s/fixture/example/"][..]],
        vec![&["head", "-n", "4"][..]],
        vec![&["head", "1000000"][..]],
        vec![&["tail", "-1"][..]],
        vec![],
    ] {
        assert_eq!(run(wire(b"fixture\n", &stages)), Err(invalid()));
    }
}

#[test]
fn reply_size_is_the_original_json_wire_size_including_newline() {
    let stdout = b"c\xc3";
    let stderr = b"\x01\n\r\t\x08\x0c\"\\\xff\xc2\x85";
    let serialized = json!({
        "stdout":Base64::encode_string(stdout),
        "stderr":String::from_utf8_lossy(stderr),
        "status":-3,
    })
    .to_string();
    assert!(reply_fits(stdout, stderr, -3, serialized.len() + 1));
    assert!(!reply_fits(stdout, stderr, -3, serialized.len()));
}

#[test]
fn a_matcher_refusal_keeps_the_diagnostic_and_the_following_bound_status() {
    let rows = [words(&["grep", "fixture"]), words(&["head", "1"])];
    let stages = rows
        .iter()
        .map(|row| stage(row).unwrap())
        .collect::<Vec<_>>();
    let (output, diagnostic, status) = apply(b"fixture\n".to_vec(), &stages, |_input, _, _| None);
    assert!(output.is_empty());
    assert_eq!(
        diagnostic,
        "hol-guard: grep: the output filter did not finish\n"
    );
    assert_eq!(status, 0); // The shell's last stage was head, not grep.
}

#[cfg(unix)]
#[test]
fn actual_matcher_and_following_byte_bound_preserve_v1_output() {
    let input = b"before\nfixture h\xc3\xa9\nafter\n";
    let answer = run(wire(input, &[&["grep", "fixture"], &["head", "-c", "10"]])).unwrap();
    let matcher = super::super::run_command(
        json!({
            "schema":"contained-output-match.v1","program":"grep","arguments":["fixture"],
            "input":Base64::encode_string(input),
        })
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    let matcher: Value = serde_json::from_slice(&matcher).unwrap();
    let expected = decoded(&matcher);
    assert_eq!(decoded(&answer), &expected[..expected.len().min(10)]);
    assert_eq!(answer["stderr"], matcher["stderr"]);
    assert_eq!(answer["status"], 0);
}

#[cfg(windows)]
#[test]
fn a_matcher_not_shipped_by_windows_keeps_its_diagnostic() {
    let answer = run(wire(b"fixture\n", &[&["rg", "fixture"]])).unwrap();
    assert!(decoded(&answer).is_empty());
    assert_eq!(answer["status"], 127);
    assert!(answer["stderr"].as_str().unwrap().contains("not found"));
}
