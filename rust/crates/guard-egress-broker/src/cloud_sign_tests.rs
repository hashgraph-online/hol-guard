use super::*;

#[test]
fn hmac_matches_the_rfc_4231_example() {
    let mac = hmac(b"Jefe", b"what do ya want for nothing?");
    assert_eq!(
        hex::encode(mac.as_slice()),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
}

#[test]
fn a_long_key_is_hashed_first() {
    let key = [0xaa_u8; 131];
    let mac = hmac(
        &key,
        b"Test Using Larger Than Block-Size Key - Hash Key First",
    );
    assert_eq!(
        hex::encode(mac.as_slice()),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );
}

// The published "get-vanilla" example of the signature version 4 test
// suite, with its documented example key.
#[test]
fn the_signature_matches_the_published_example() {
    let headers = vec![
        ("host".to_owned(), "example.amazonaws.com".to_owned()),
        ("x-amz-date".to_owned(), "20150830T123600Z".to_owned()),
    ];
    let value = authorization(
        &Key {
            access_key: "AKIDEXAMPLE",
            secret: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        },
        &Signed {
            method: "GET",
            path: "/",
            query: "",
            headers: &headers,
            payload_hash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            time: "20150830T123600Z",
            region: "us-east-1",
            service: "service",
        },
    );
    assert_eq!(
        value.as_str(),
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
         SignedHeaders=host;x-amz-date, \
         Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
    );
}

#[test]
fn the_query_is_sorted_and_encoded_once() {
    assert_eq!(
        canonical_query("b=2&a=x%20y&a=1&c").unwrap(),
        "a=1&a=x%20y&b=2&c="
    );
    assert_eq!(canonical_query("k=a%2Fb").unwrap(), "k=a%2Fb");
    assert_eq!(canonical_query("k=a/b").unwrap(), "k=a%2Fb");
    assert!(canonical_query("k=%zz").is_none());
    assert!(canonical_query("k=%2").is_none());
}

#[test]
fn values_and_paths_take_their_canonical_form() {
    assert_eq!(canonical_value("  a   b  c "), "a b c");
    assert_eq!(encode(b"/a b/%41", true), "/a%20b/%2541");
    assert_eq!(encode(b"a/b", false), "a%2Fb");
}
