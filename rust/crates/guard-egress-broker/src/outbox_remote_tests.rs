use std::io::Cursor;

use super::*;

#[test]
fn repository_paths_normalise_and_refuse_traversal() {
    assert_eq!(
        https_path("/Example-Org/App.git").as_deref(),
        Some("/Example-Org/App")
    );
    assert_eq!(
        https_path("/example-org/app/").as_deref(),
        Some("/example-org/app")
    );
    for bad in [
        "",
        "/",
        "example-org/app",
        "/example-org/../app",
        "/example-org/./app",
        "/example-org//app",
        "/example-org/app?x=1",
        "/example-org/app%2F",
        "/example-org\\app",
    ] {
        assert!(https_path(bad).is_none(), "{bad}");
    }
}

#[test]
fn pinned_remotes_have_stable_distinct_ids() {
    let one = PinnedRemote::https("git.example.test", "/example-org/app.git").unwrap();
    let same = PinnedRemote::https("GIT.example.test", "/example-org/app/").unwrap();
    let other = PinnedRemote::https("git.example.test", "/example-org/other").unwrap();
    assert_eq!(one, same);
    // The path keeps its case: a host may serve both spellings.
    let cased = PinnedRemote::https("git.example.test", "/Example-Org/App").unwrap();
    assert_ne!(one, cased);
    assert!(matches!(&cased.remote, Remote::Https { path, .. } if path == "/Example-Org/App"));
    assert_ne!(one.id, other.id);
    assert_eq!(one.id.len(), 32);
    assert!(PinnedRemote::https("127.0.0.1", "/example-org/app").is_none());
    let root = if cfg!(windows) { "C:" } else { "" };
    let path = format!("{root}/srv/example/app.git");
    let local = PinnedRemote::local(Path::new(&path)).unwrap();
    assert_ne!(local.id, one.id);
    assert!(PinnedRemote::local(Path::new("relative/app.git")).is_none());
}

#[cfg(windows)]
#[test]
fn a_resolved_local_path_is_spelled_as_git_reads_it() {
    for (resolved, plain) in [
        (r"\\?\C:\srv\example\app.git", r"C:\srv\example\app.git"),
        (
            r"\\?\UNC\files.example.test\srv\app.git",
            r"\\files.example.test\srv\app.git",
        ),
    ] {
        let local = PinnedRemote::local(Path::new(resolved)).unwrap();
        assert_eq!(local, PinnedRemote::local(Path::new(plain)).unwrap());
        assert!(matches!(&local.remote, Remote::Local { path } if path == Path::new(plain)));
    }
}

#[test]
fn paths_are_percent_encoded_for_the_api() {
    assert_eq!(encode_path("feature/item-1"), "feature/item-1");
    assert_eq!(encode_path("a b#c"), "a%20b%23c");
}

fn response(text: &[u8]) -> Result<Response, Refusal> {
    read_response(Box::new(Cursor::new(text.to_vec())))
}

#[test]
fn a_length_framed_response_reads_its_body() {
    let parsed = response(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhelloEXTRA",
    )
    .unwrap();
    assert_eq!(parsed.status, 200);
    assert_eq!(parsed.content_type.as_deref(), Some("text/plain"));
    assert_eq!(parsed.read_all(100).unwrap(), b"hello");
}

#[test]
fn a_chunked_response_is_decoded() {
    let parsed = response(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6;x=y\r\n world\r\n0\r\n\r\n",
    )
    .unwrap();
    assert_eq!(parsed.read_all(100).unwrap(), b"hello world");
}

#[test]
fn a_gzip_response_is_decoded() {
    use std::io::Write as _;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(b"compressed").unwrap();
    let gz = encoder.finish().unwrap();
    let mut raw = format!(
        "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
        gz.len()
    )
    .into_bytes();
    raw.extend_from_slice(&gz);
    assert_eq!(
        response(&raw).unwrap().read_all(100).unwrap(),
        b"compressed"
    );
}

#[test]
fn a_close_delimited_response_reads_to_the_end() {
    let parsed = response(b"HTTP/1.1 404 Not Found\r\n\r\nmissing").unwrap();
    assert_eq!(parsed.status, 404);
    assert_eq!(parsed.read_all(100).unwrap(), b"missing");
}

#[test]
fn an_oversized_body_is_refused() {
    let parsed = response(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789").unwrap();
    assert!(parsed.read_all(5).is_none());
}

#[test]
fn malformed_responses_are_refused() {
    for bad in [
        &b"HTTP/2 200 OK\r\n\r\n"[..],
        b"HTTP/1.1 abc OK\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Encoding: br\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nno colon\r\n\r\n",
        b"HTTP/1.1 200 OK\r\n",
    ] {
        assert!(response(bad).is_err(), "{}", String::from_utf8_lossy(bad));
    }
}

#[test]
fn a_broken_chunk_is_an_error() {
    let parsed =
        response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nhello\r\n").unwrap();
    assert!(parsed.read_all(100).is_none());
}

#[test]
fn the_outbox_sends_only_git_and_code_host_credentials() {
    use guard_contracts::CredentialFamilyV1 as Family;
    assert!(outbox_lends(Family::GitHttps));
    assert!(outbox_lends(Family::CodeHostApi));
    for family in [
        Family::CloudCli,
        Family::ClusterApi,
        Family::PackageRegistry,
    ] {
        assert!(!outbox_lends(family), "{family:?}");
    }
}
