use super::*;

const VALUE: &[u8] = b"synthetic-lent-value-0123456789";

fn filter() -> KnownSecrets {
    let mut filter = KnownSecrets::default();
    assert!(filter.register(VALUE));
    filter
}

#[test]
fn the_plain_value_is_found_anywhere_in_a_request() {
    let filter = filter();
    let mut request = b"GET /search?q=".to_vec();
    request.extend_from_slice(VALUE);
    request.extend_from_slice(b" HTTP/1.1\r\n\r\n");
    assert!(filter.found_in(&request));
    assert!(!filter.found_in(b"GET /search?q=ordinary HTTP/1.1\r\n\r\n"));
}

#[test]
fn hex_and_percent_forms_are_found() {
    let filter = filter();
    assert!(filter.found_in(format!("x={}", hex::encode(VALUE)).as_bytes()));
    assert!(filter.found_in(format!("x={}", hex::encode_upper(VALUE)).as_bytes()));
    let mut spaced = KnownSecrets::default();
    assert!(spaced.register(b"value with/slash+plus"));
    assert!(spaced.found_in(b"q=value%20with%2Fslash%2Bplus&n=1"));
}

#[test]
fn base64_is_found_at_every_alignment_and_in_both_alphabets() {
    let filter = filter();
    for prefix in ["", "a", "ab", "abc", "user:", "user1:"] {
        let mut text = prefix.as_bytes().to_vec();
        text.extend_from_slice(VALUE);
        text.extend_from_slice(b"-tail");
        for engine in [
            &base64::engine::general_purpose::STANDARD,
            &base64::engine::general_purpose::URL_SAFE,
        ] {
            let encoded = engine.encode(&text);
            assert!(filter.found_in(encoded.as_bytes()), "prefix {prefix:?}");
        }
    }
}

#[test]
fn a_value_that_only_shares_a_prefix_is_not_found() {
    let filter = filter();
    assert!(!filter.found_in(&VALUE[..VALUE.len() - 1]));
    let mut changed = VALUE.to_vec();
    *changed.last_mut().unwrap() = b'X';
    assert!(!filter.found_in(&changed));
}

#[test]
fn short_values_are_not_registered() {
    let mut filter = KnownSecrets::default();
    assert!(!filter.register(b"short"));
    assert!(filter.is_empty());
    assert!(!filter.found_in(b"short"));
}

#[test]
fn the_debug_form_never_shows_a_value() {
    let shown = format!("{:?}", filter());
    assert!(!shown.contains("synthetic"));
    assert!(shown.contains("forms"));
}

#[test]
fn a_head_carries_a_value_in_its_target_or_any_header() {
    let filter = filter();
    let value = String::from_utf8(VALUE.to_vec()).unwrap();
    let head = |target: &str, name: &str, header: &str| {
        crate::request::parse_head(
            format!("GET {target} HTTP/1.1\r\nHost: docs.example.test\r\n{name}: {header}\r\n\r\n")
                .as_bytes(),
        )
        .unwrap()
    };
    assert!(filter.found_in_head(&head(&format!("/q?k={value}"), "Accept", "*/*")));
    assert!(filter.found_in_head(&head("/q", "X-Note", &value)));
    assert!(filter.found_in_head(&head("/q", &format!("X-{value}"), "1")));
    assert!(!filter.found_in_head(&head("/q", "Accept", "*/*")));
    assert!(!KnownSecrets::default().found_in_head(&head(&format!("/q?k={value}"), "A", "b")));
}

#[test]
fn a_stream_is_searched_across_read_boundaries() {
    struct Dribble<'a>(&'a [u8], usize);
    impl std::io::Read for Dribble<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let count = self.1.min(self.0.len()).min(buffer.len());
            buffer[..count].copy_from_slice(&self.0[..count]);
            self.0 = &self.0[count..];
            Ok(count)
        }
    }
    let filter = filter();
    let mut text = vec![b'x'; 40_000];
    text.extend_from_slice(VALUE);
    text.extend_from_slice(&[b'y'; 100]);
    for step in [1, 7, 16 * 1024] {
        assert_eq!(
            filter.found_in_stream(&mut Dribble(&text, step), 1 << 20),
            Some(true)
        );
    }
    let plain = vec![b'x'; 50_000];
    assert_eq!(
        filter.found_in_stream(&mut Dribble(&plain, 9), 1 << 20),
        Some(false)
    );
    assert_eq!(filter.found_in_stream(&mut Dribble(&plain, 9), 1000), None);
}

#[test]
fn every_percent_spelling_of_a_value_is_found() {
    let mut filter = KnownSecrets::default();
    assert!(filter.register(b"alpha/beta+gamma"));
    assert!(filter.found_in(b"?token=alpha%2Fbeta%2Bgamma"));
    assert!(filter.found_in(b"?token=alpha%2fbeta%2bgamma"));
    assert!(filter.found_in(b"?token=alpha/beta%2Bgamma"));
    assert!(filter.found_in(b"?token=%61lpha%2fbeta+gamma"));
    assert!(!filter.found_in(b"?token=alpha%2Fbeta%2Bdelta"));
    assert!(!filter.found_in(b"100% sure, %zz is no escape"));
}

#[test]
fn a_screened_copy_stops_before_a_value_passes() {
    struct Dribble<'a>(&'a [u8], usize);
    impl std::io::Read for Dribble<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let count = self.1.min(self.0.len()).min(buffer.len());
            buffer[..count].copy_from_slice(&self.0[..count]);
            self.0 = &self.0[count..];
            Ok(count)
        }
    }
    let filter = filter();
    let mut text = vec![b'x'; 40_000];
    text.extend_from_slice(VALUE);
    text.extend_from_slice(&[b'y'; 100]);
    for step in [1, 7, 16 * 1024] {
        let mut out = Vec::new();
        let (written, found) = filter.screened_copy(&mut Dribble(&text, step), &mut out);
        assert!(found);
        assert_eq!(written, out.len() as u64);
        assert!(!filter.found_in(&out));
        // Nothing past the start of the value was released.
        assert!(out.len() <= 40_000);
    }
    let plain = vec![b'x'; 50_000];
    let mut out = Vec::new();
    let (written, found) = filter.screened_copy(&mut Dribble(&plain, 9), &mut out);
    assert!(!found);
    assert_eq!(written, 50_000);
    assert_eq!(out, plain);
}
