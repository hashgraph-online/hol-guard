use super::*;

#[test]
fn names_are_lowercased_and_lose_one_trailing_dot() {
    assert_eq!(
        Host::parse("Registry.Example.TEST."),
        Some(Host::Name("registry.example.test".into()))
    );
    assert_eq!(Host::parse("example.test.."), None);
}

#[test]
fn internationalized_names_take_their_ascii_form() {
    assert_eq!(
        Host::parse("bücher.example"),
        Some(Host::Name("xn--bcher-kva.example".into()))
    );
    // A last label whose first character is wider than one byte.
    assert_eq!(
        Host::parse("example.中国"),
        Some(Host::Name("example.xn--fiqs8s".into()))
    );
}

#[test]
fn the_dns_length_limit_applies_to_the_ascii_form() {
    // Seven labels of twenty `é`: 286 bytes as typed, under 253 as ASCII.
    let unicode = vec!["é".repeat(20); 7].join(".");
    assert!(unicode.len() > MAX_NAME);
    let Some(Host::Name(ascii)) = Host::parse(&unicode) else {
        panic!("a name DNS can hold once converted");
    };
    assert!(ascii.len() <= MAX_NAME);
    assert_eq!(Host::parse(&ascii), Some(Host::Name(ascii.clone())));
    // A name too long once converted is still refused.
    assert_eq!(Host::parse(&vec!["a".repeat(60); 5].join(".")), None);
    assert_eq!(Host::parse(&"é".repeat(MAX_SPELLING)), None);
}

#[test]
fn addresses_stay_addresses() {
    assert_eq!(
        Host::parse("192.0.2.10"),
        Some(Host::Address("192.0.2.10".parse().unwrap()))
    );
    assert_eq!(
        Host::parse("[2001:db8::1]"),
        Some(Host::Address("2001:db8::1".parse().unwrap()))
    );
}

#[test]
fn numeric_spellings_of_an_address_are_refused() {
    for spelling in [
        "2130706433",
        "0x7f.1",
        "127.1",
        "0177.0.0.1",
        "example.0x10",
    ] {
        assert_eq!(Host::parse(spelling), None, "{spelling}");
    }
}

#[test]
fn anything_but_a_bare_host_is_refused() {
    for spelling in [
        "",
        "user@example.test",
        "example.test/path",
        "*.example.test",
        "-bad.example.test",
        "a..b",
        "example test",
    ] {
        assert_eq!(Host::parse(spelling), None, "{spelling:?}");
    }
    assert_eq!(Host::parse(&"a".repeat(64)), None);
}

#[test]
fn authorities_need_a_port() {
    assert_eq!(
        Destination::parse_authority("example.test:443"),
        Some(Destination {
            host: Host::Name("example.test".into()),
            port: 443
        })
    );
    assert_eq!(
        Destination::parse_authority("[::1]:8080").map(|d| d.port),
        Some(8080)
    );
    for text in [
        "example.test",
        "example.test:",
        "example.test:0",
        "example.test:65536",
        "example.test:+1",
        "::1:80",
    ] {
        assert_eq!(Destination::parse_authority(text), None, "{text}");
    }
}

#[test]
fn local_hosts_cover_every_loopback_spelling() {
    for text in [
        "localhost",
        "app.localhost",
        "127.0.0.1",
        "[::1]",
        "0.0.0.0",
        "169.254.1.1",
    ] {
        assert!(Host::parse(text).unwrap().is_local(), "{text}");
    }
    let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
    assert!(is_local_address(&mapped));
    assert!(!Host::parse("example.test").unwrap().is_local());
}

#[test]
fn internal_addresses_include_private_and_shared_ranges() {
    for text in [
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "fd00::1",
        "fe80::1",
        "224.0.0.1",
        "::ffff:10.0.0.1",
        "192.0.0.8",
        "198.18.0.1",
        "198.19.255.1",
        "::10.0.0.1",
        "64:ff9b::a00:1",
        "64:ff9b::7f00:1",
        "64:ff9b:1::1",
        "2002:a00:1::1",
        "2002:7f00:1::1",
        "2001:0:4136:e378::1",
    ] {
        let address: IpAddr = text.parse().unwrap();
        assert!(is_internal_address(&address), "{text}");
    }
    for text in ["198.51.100.7", "64:ff9b::c633:6407", "2002:c633:6407::1"] {
        let public: IpAddr = text.parse().unwrap();
        assert!(!is_internal_address(&public), "{text}");
    }
}

#[test]
fn loopback_private_and_link_local_addresses_are_internal_and_the_documentation_range_is_not() {
    for text in [
        "127.0.0.1",
        "127.8.8.8",
        "::1",
        "::ffff:127.0.0.1",
        "169.254.169.254",
        "10.0.0.1",
        "172.31.0.1",
        "192.168.0.1",
        "0.0.0.0",
    ] {
        let address: IpAddr = text.parse().unwrap();
        assert!(is_internal_address(&address), "{text}");
    }
    // The scripted Gauntlet's stand-in answers here. The range gets no rule of its own.
    for text in ["192.0.2.10", "198.51.100.10", "203.0.113.10"] {
        let address: IpAddr = text.parse().unwrap();
        assert!(!is_internal_address(&address), "{text}");
    }
}

#[test]
fn a_local_destination_keeps_an_explicit_ipv6_loopback() {
    let v4: IpAddr = Ipv4Addr::LOCALHOST.into();
    let v6: IpAddr = Ipv6Addr::LOCALHOST.into();
    assert_eq!(Host::parse("[::1]").unwrap().loopback_addresses(), [v6]);
    assert_eq!(Host::parse("::1").unwrap().loopback_addresses(), [v6]);
    assert_eq!(Host::parse("127.0.0.1").unwrap().loopback_addresses(), [v4]);
    assert_eq!(
        Host::parse("localhost").unwrap().loopback_addresses(),
        [v4, v6]
    );
}

#[test]
fn display_round_trips() {
    let destination = Destination::parse_authority("[2001:db8::1]:443").unwrap();
    assert_eq!(destination.to_string(), "[2001:db8::1]:443");
    assert_eq!(
        Destination::parse_authority(&destination.to_string()),
        Some(destination)
    );
}
