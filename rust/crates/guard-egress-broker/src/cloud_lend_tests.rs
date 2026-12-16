use super::*;
use crate::request::parse_head;

const BOX_SIGNATURE: &str = "Authorization: AWS4-HMAC-SHA256 \
    Credential=GUARDPLACEHOLDERKEYID/20260101/eu-west-2/ec2/aws4_request, \
    SignedHeaders=host;x-amz-date, Signature=00\r\n";

fn head(text: &str) -> Head {
    parse_head(text.as_bytes()).unwrap()
}

fn host(name: &str) -> Host {
    Host::parse(name).unwrap()
}

fn lent(token: Option<&str>) -> Lent {
    Lent::signing(
        "SYNTHETICKEYID000001".to_owned(),
        "synthetic-signing-secret-value".to_owned(),
        token.map(str::to_owned),
    )
    .unwrap()
}

#[test]
fn only_the_provider_endpoints_are_api_hosts() {
    for name in [
        "sts.amazonaws.com",
        "ec2.eu-west-2.amazonaws.com",
        "example-bucket.s3.amazonaws.com",
        "example-bucket.s3.eu-west-2.amazonaws.com",
        "s3.us-gov-west-1.amazonaws.com",
    ] {
        assert!(api_host(&host(name)), "{name}");
    }
    for name in [
        "amazonaws.com",
        "example.execute-api.eu-west-2.amazonaws.com",
        "example-1.eu-west-2.elb.amazonaws.com",
        "search-example.eu-west-2.es.amazonaws.com",
        "ec2.notaregion.amazonaws.com",
        "ec2.eu-west-2.amazonaws.com.example.test",
        "example.test",
    ] {
        assert!(!api_host(&host(name)), "{name}");
    }
}

#[test]
fn reads_are_lent_and_everything_else_is_held() {
    let query = head("GET /?Action=DescribeInstances&Version=2016-11-15 HTTP/1.1\r\nHost: ec2.eu-west-2.amazonaws.com\r\n\r\n");
    assert_eq!(verdict(&query, b""), Use::Lend);
    let run =
        head("GET /?Action=RunInstances HTTP/1.1\r\nHost: ec2.eu-west-2.amazonaws.com\r\n\r\n");
    assert_eq!(verdict(&run, b""), Use::Held);
    let form = head("POST / HTTP/1.1\r\nHost: sts.amazonaws.com\r\nContent-Type: application/x-www-form-urlencoded; charset=utf-8\r\nContent-Length: 43\r\n\r\n");
    assert_eq!(
        verdict(&form, b"Action=GetCallerIdentity&Version=2011-06-15"),
        Use::Lend
    );
    assert_eq!(
        verdict(&form, b"Action=AssumeRole&Version=2011-06-15"),
        Use::Held
    );
    assert_eq!(verdict(&form, b"Action=GetSessionToken"), Use::Held);
    // Two different actions in one request are held.
    let mixed = head("POST /?Action=DescribeInstances HTTP/1.1\r\nHost: ec2.eu-west-2.amazonaws.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 25\r\n\r\n");
    assert_eq!(verdict(&mixed, b"Action=TerminateInstances"), Use::Held);
    let json = |target: &str| {
        head(&format!(
            "POST / HTTP/1.1\r\nHost: secretsmanager.eu-west-2.amazonaws.com\r\nX-Amz-Target: {target}\r\nContent-Length: 2\r\n\r\n"
        ))
    };
    assert_eq!(
        verdict(&json("secretsmanager.ListSecrets"), b"{}"),
        Use::Held
    );
    assert_eq!(
        verdict(&json("secretsmanager.GetSecretValue"), b"{}"),
        Use::Held
    );
    assert_eq!(
        verdict(&json("DynamoDB_20120810.GetItem"), b"{}"),
        Use::Lend
    );
    assert_eq!(
        verdict(&json("DynamoDB_20120810.DeleteTable"), b"{}"),
        Use::Held
    );
    assert_eq!(verdict(&json("Logs_20140328.Listless"), b"{}"), Use::Held);
}

#[test]
fn rest_services_read_with_get_and_head_only() {
    let get = head("GET /example-object HTTP/1.1\r\nHost: example-bucket.s3.amazonaws.com\r\n\r\n");
    assert_eq!(verdict(&get, b""), Use::Lend);
    let put = head("PUT /example-object HTTP/1.1\r\nHost: example-bucket.s3.amazonaws.com\r\nContent-Length: 2\r\n\r\n");
    assert_eq!(verdict(&put, b"{}"), Use::Held);
    let delete = head("POST /?delete HTTP/1.1\r\nHost: example-bucket.s3.amazonaws.com\r\nContent-Length: 2\r\n\r\n");
    assert_eq!(verdict(&delete, b"{}"), Use::Held);
}

#[test]
fn a_lent_read_is_signed_for_the_box_scope_with_the_person_key() {
    let request = head(&format!(
        "GET /?Action=DescribeInstances&Version=2016-11-15 HTTP/1.1\r\nHost: ec2.eu-west-2.amazonaws.com\r\n{BOX_SIGNATURE}X-Amz-Date: 20260101T000000Z\r\nX-Amz-Security-Token: box-token\r\n\r\n"
    ));
    let applied = sign(
        &lent(Some("synthetic-session-token")),
        &request,
        "ec2.eu-west-2.amazonaws.com",
        b"",
    )
    .unwrap();
    let value = applied.authorization.as_str();
    assert!(value.starts_with("AWS4-HMAC-SHA256 Credential=SYNTHETICKEYID000001/"));
    assert!(value.contains("/eu-west-2/ec2/aws4_request, "));
    assert!(
        value.contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token, ")
    );
    assert!(!value.contains("GUARDPLACEHOLDER"));
    let names: Vec<&str> = applied.headers.iter().map(|(name, _)| *name).collect();
    assert_eq!(
        names,
        ["X-Amz-Date", "X-Amz-Content-Sha256", "X-Amz-Security-Token"]
    );
    assert!(applied
        .headers
        .iter()
        .any(|(_, value)| value == "synthetic-session-token"));
    assert!(!applied
        .headers
        .iter()
        .any(|(_, value)| value == "box-token"));
}

#[test]
fn an_unsigned_or_odd_box_request_is_not_signed() {
    let unsigned =
        head("GET /example-object HTTP/1.1\r\nHost: example-bucket.s3.amazonaws.com\r\n\r\n");
    assert!(sign(
        &lent(None),
        &unsigned,
        "example-bucket.s3.amazonaws.com",
        b""
    )
    .is_none());
    let odd = head("GET / HTTP/1.1\r\nHost: sts.amazonaws.com\r\nAuthorization: AWS4-HMAC-SHA256 Credential=K/2026/us-east-1/sts/aws4_request\r\n\r\n");
    assert!(sign(&lent(None), &odd, "sts.amazonaws.com", b"").is_none());
    let upper = head("GET / HTTP/1.1\r\nHost: sts.amazonaws.com\r\nAuthorization: AWS4-HMAC-SHA256 Credential=K/20260101/US-EAST-1/sts/aws4_request\r\n\r\n");
    assert!(sign(&lent(None), &upper, "sts.amazonaws.com", b"").is_none());
}

#[test]
fn a_signing_key_needs_clean_parts() {
    assert!(Lent::signing("K".to_owned(), "secret value".to_owned(), None).is_none());
    assert!(Lent::signing(String::new(), "s".to_owned(), None).is_none());
    assert!(Lent::signing("K".to_owned(), "s".to_owned(), Some(String::new())).is_none());
    assert!(Lent::signing("K".to_owned(), "s".to_owned(), None).is_some());
}
