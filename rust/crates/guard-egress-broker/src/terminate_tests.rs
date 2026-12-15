use super::*;
use crate::request::parse_head;

#[test]
fn absolute_targets_split_into_destination_and_origin() {
    let (destination, origin) = absolute_target("http://docs.example.test/guide?page=2").unwrap();
    assert_eq!(destination.host, Host::parse("docs.example.test").unwrap());
    assert_eq!(destination.port, 80);
    assert_eq!(origin, "/guide?page=2");

    let (destination, origin) = absolute_target("HTTP://docs.example.test:8080").unwrap();
    assert_eq!(destination.port, 8080);
    assert_eq!(origin, "/");
}

#[test]
fn absolute_targets_refuse_other_shapes() {
    for target in [
        "/relative",
        "https://docs.example.test/",
        "ftp://docs.example.test/",
        "http://user:pw@docs.example.test/",
        "http://docs.example.test/#frag",
        "http://docs.example.test:0/",
        "http://",
    ] {
        assert!(absolute_target(target).is_none(), "{target}");
    }
}

#[test]
fn absolute_targets_keep_addresses_as_addresses() {
    let (destination, _) = absolute_target("http://127.0.0.1:5173/").unwrap();
    assert!(destination.host.is_local());
    let (destination, _) = absolute_target("http://[::1]:5173/").unwrap();
    assert!(destination.host.is_local());
}

#[test]
fn the_host_header_omits_the_default_port() {
    let name = Destination::parse_authority("docs.example.test:443").unwrap();
    assert_eq!(host_header(&name, 443), "docs.example.test");
    assert_eq!(host_header(&name, 80), "docs.example.test:443");
    let address = Destination::parse_authority("[::1]:5173").unwrap();
    assert_eq!(host_header(&address, 80), "[::1]:5173");
}

#[test]
fn the_rebuilt_head_replaces_host_and_drops_proxy_headers() {
    let head = parse_head(
        b"GET http://docs.example.test/a HTTP/1.1\r\nHost: other.example.test\r\nProxy-Authorization: Basic abc\r\nAccept: text/html\r\nConnection: keep-alive\r\n\r\n",
    )
    .unwrap();
    let rebuilt = String::from_utf8(rebuilt_head(&head, "/a", "docs.example.test")).unwrap();
    assert_eq!(
        rebuilt,
        "GET /a HTTP/1.1\r\nHost: docs.example.test\r\nAccept: text/html\r\nConnection: close\r\n\r\n"
    );
}

#[test]
fn prefixed_bytes_come_before_the_socket() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    server.write_all(b"tail").unwrap();
    drop(server);
    let mut prefixed = Prefixed::new(b"head-".to_vec(), client);
    let mut text = String::new();
    prefixed.read_to_string(&mut text).unwrap();
    assert_eq!(text, "head-tail");
}
