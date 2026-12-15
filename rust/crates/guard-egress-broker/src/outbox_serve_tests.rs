use super::*;
use crate::outbox_classify::PushClass;

#[test]
fn smart_http_calls_split_into_repository_and_service() {
    assert_eq!(
        call(
            "GET",
            "/example-org/app.git/info/refs?service=git-receive-pack"
        ),
        Some(Call::Advertise(
            "/example-org/app.git",
            Service::ReceivePack
        ))
    );
    assert_eq!(
        call("POST", "/example-org/app.git/git-upload-pack"),
        Some(Call::Rpc("/example-org/app.git", Service::UploadPack))
    );
    for (method, target) in [
        ("GET", "/example-org/app.git/info/refs"),
        ("GET", "/example-org/app.git/info/refs?service=git-annex"),
        ("POST", "/example-org/app.git/git-receive-pack?x=1"),
        ("POST", "/example-org/app.git/objects"),
        ("PUT", "/example-org/app.git/git-receive-pack"),
        ("GET", "/example-org/app.git/HEAD"),
    ] {
        assert_eq!(call(method, target), None, "{method} {target}");
    }
}

#[test]
fn an_answer_carries_the_effect_headers() {
    let answer = Answer {
        status: 200,
        content_type: Some("application/x-git-receive-pack-result".into()),
        body: b"report".to_vec(),
        class: Some(PushClass::Force),
        digest: Some("ab".repeat(32)),
    };
    let mut out = Vec::new();
    let written = write_answer(&mut out, &answer).unwrap();
    assert_eq!(written as usize, out.len());
    let text = String::from_utf8(out).unwrap();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(text.contains("X-Guard-Effect-Class: git.push.force\r\n"));
    assert!(text.contains(&format!("X-Guard-Effect: {}\r\n", "ab".repeat(32))));
    assert!(text.contains("Content-Length: 6\r\n"));
    assert!(text.ends_with("\r\n\r\nreport"));
}

#[test]
fn a_content_type_with_a_line_break_is_dropped() {
    let answer = Answer {
        status: 502,
        content_type: Some("text/plain\r\nSet-Cookie: x".into()),
        body: Vec::new(),
        class: None,
        digest: None,
    };
    let mut out = Vec::new();
    write_answer(&mut out, &answer).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"));
    assert!(!text.contains("Set-Cookie"));
    assert!(!text.contains("X-Guard-Effect"));
}
