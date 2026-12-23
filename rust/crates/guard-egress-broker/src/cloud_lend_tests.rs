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

/// The box's signature header for `service`.
fn signature(service: &str) -> String {
    format!(
        "Authorization: AWS4-HMAC-SHA256 \
         Credential=GUARDPLACEHOLDERKEYID/20260101/eu-west-2/{service}/aws4_request, \
         SignedHeaders=host;x-amz-date, Signature=00\r\n"
    )
}

const JSON_TYPE: &str = "Content-Type: application/x-amz-json-1.1\r\n";

/// A request to `name`, signed by the box for the host's own service.
fn at(method_target: &str, name: &str, extra: &str) -> (Head, Host) {
    let service = name.split('.').next().unwrap();
    let text = format!(
        "{method_target} HTTP/1.1\r\nHost: {name}\r\n{}{extra}\r\n",
        signature(service)
    );
    (head(&text), host(name))
}

#[test]
fn only_the_provider_endpoints_are_api_hosts() {
    for name in [
        "sts.amazonaws.com",
        "ec2.eu-west-2.amazonaws.com",
        "dynamodb.us-gov-west-1.amazonaws.com",
    ] {
        assert!(api_host(&host(name)), "{name}");
    }
    for name in [
        "amazonaws.com",
        "example-bucket.s3.amazonaws.com",
        "example-bucket.s3.eu-west-2.amazonaws.com",
        "s3.eu-west-2.amazonaws.com",
        "apigateway.eu-west-2.amazonaws.com",
        "lambda.eu-west-2.amazonaws.com",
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
    let ec2 = "ec2.eu-west-2.amazonaws.com";
    let (query, to) = at("GET /?Action=DescribeInstances&Version=2016-11-15", ec2, "");
    assert_eq!(verdict(&query, &to, b""), Use::Lend);
    let (run, to) = at("GET /?Action=RunInstances", ec2, "");
    assert_eq!(verdict(&run, &to, b""), Use::Held);
    let form_type = "Content-Type: application/x-www-form-urlencoded; charset=utf-8\r\n";
    let (form, sts) = at("POST /", "sts.amazonaws.com", form_type);
    assert_eq!(
        verdict(&form, &sts, b"Action=GetCallerIdentity&Version=2011-06-15"),
        Use::Lend
    );
    assert_eq!(
        verdict(&form, &sts, b"Action=AssumeRole&Version=2011-06-15"),
        Use::Held
    );
    assert_eq!(verdict(&form, &sts, b"Action=GetSessionToken"), Use::Held);
    // Two different actions in one request are held.
    let (mixed, to) = at("POST /?Action=DescribeInstances", ec2, form_type);
    assert_eq!(
        verdict(&mixed, &to, b"Action=TerminateInstances"),
        Use::Held
    );
    // A body that is not a form cannot be read for its action, so a read
    // named in the query does not lend it.
    let (unlabelled, to) = at("POST /?Action=DescribeInstances", ec2, "");
    assert_eq!(
        verdict(&unlabelled, &to, b"Action=TerminateInstances"),
        Use::Held
    );
    let text_type = "Content-Type: text/plain\r\n";
    let (plain, to) = at("POST /?Action=DescribeInstances", ec2, text_type);
    assert_eq!(
        verdict(&plain, &to, b"Action=TerminateInstances"),
        Use::Held
    );
    assert_eq!(verdict(&plain, &to, b""), Use::Lend);
    let json = |name: &str, target: &str| {
        at(
            "POST /",
            name,
            &format!("X-Amz-Target: {target}\r\n{JSON_TYPE}"),
        )
    };
    let secrets = "secretsmanager.eu-west-2.amazonaws.com";
    let dynamodb = "dynamodb.eu-west-2.amazonaws.com";
    for (name, target, usage) in [
        (secrets, "secretsmanager.ListSecrets", Use::Held),
        (secrets, "secretsmanager.GetSecretValue", Use::Held),
        (dynamodb, "DynamoDB_20120810.GetItem", Use::Lend),
        (dynamodb, "DynamoDB_20120810.DeleteTable", Use::Held),
        (
            "logs.eu-west-2.amazonaws.com",
            "Logs_20140328.Listless",
            Use::Held,
        ),
    ] {
        let (request, to) = json(name, target);
        assert_eq!(verdict(&request, &to, b"{}"), usage, "{target}");
    }
}

#[test]
fn reads_that_return_start_up_scripts_or_definitions_are_held() {
    let ec2 = "ec2.eu-west-2.amazonaws.com";
    for action in [
        "DescribeInstanceAttribute",
        "DescribeLaunchTemplateVersions",
        "GetLaunchTemplateData",
        "GetConsoleOutput",
    ] {
        let (request, to) = at(&format!("GET /?Action={action}"), ec2, "");
        assert_eq!(verdict(&request, &to, b""), Use::Held, "{action}");
    }
    let (request, to) = at(
        "POST /",
        "ecs.eu-west-2.amazonaws.com",
        concat!(
            "X-Amz-Target: AmazonEC2ContainerServiceV20141113.DescribeTaskDefinition\r\n",
            "Content-Type: application/x-amz-json-1.1\r\n"
        ),
    );
    assert_eq!(verdict(&request, &to, b"{}"), Use::Held);
}

#[test]
fn a_read_named_on_a_write_method_or_another_service_is_held() {
    let ec2 = "ec2.eu-west-2.amazonaws.com";
    for method in ["PUT", "DELETE", "HEAD"] {
        let (request, to) = at(&format!("{method} /?Action=DescribeInstances"), ec2, "");
        assert_eq!(verdict(&request, &to, b""), Use::Held, "{method}");
    }
    let (target_on_get, to) = at(
        "GET /",
        "dynamodb.eu-west-2.amazonaws.com",
        concat!(
            "X-Amz-Target: DynamoDB_20120810.GetItem\r\n",
            "Content-Type: application/x-amz-json-1.1\r\n"
        ),
    );
    assert_eq!(verdict(&target_on_get, &to, b""), Use::Held);
    // The box signs for one service and sends to another.
    let text = format!(
        "GET /?Action=DescribeInstances HTTP/1.1\r\nHost: sts.amazonaws.com\r\n{}\r\n",
        signature("ec2")
    );
    assert_eq!(
        verdict(&head(&text), &host("sts.amazonaws.com"), b""),
        Use::Held
    );
    // An unsigned request names no service.
    let unsigned = head(
        "GET /?Action=DescribeInstances HTTP/1.1\r\nHost: ec2.eu-west-2.amazonaws.com\r\n\r\n",
    );
    assert_eq!(verdict(&unsigned, &host(ec2), b""), Use::Held);
    // A request that names no action is held, a plain GET included.
    let (bare, to) = at("GET /example", ec2, "");
    assert_eq!(verdict(&bare, &to, b""), Use::Held);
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

#[test]
fn reads_that_return_scripts_output_or_task_tokens_are_held() {
    for action in [
        "GetDocument",
        "GetCommandInvocation",
        "DescribeStateMachine",
        "DescribeStateMachineForExecution",
        "GetActivityTask",
        "DescribeLaunchConfigurations",
        "DescribeLaunchTemplateVersions",
        "ListCommands",
        "ListTargetsByRule",
        "DescribeTasks",
        "DescribeStacks",
        "DescribeConnection",
        "DescribeAutomationExecutions",
        "GetMaintenanceWindowTask",
        "DescribeAssociation",
        "ListAssociationVersions",
        "DescribeVpnConnections",
        "GetVpnConnectionDeviceSampleConfiguration",
        "DescribeSpotFleetRequests",
        "DescribeSpotInstanceRequests",
        "DescribeStackSet",
        "DescribeChangeSet",
    ] {
        assert!(!read_action(action), "{action}");
    }
    for action in [
        "DescribeInstances",
        "ListStateMachines",
        "ListDocuments",
        "DescribeAutoScalingGroups",
        "ListRules",
        "DescribeServices",
    ] {
        assert!(read_action(action), "{action}");
    }
}

#[test]
fn a_target_counts_only_on_a_json_body_the_provider_receives() {
    let ec2 = "ec2.eu-west-2.amazonaws.com";
    let dynamodb = "dynamodb.eu-west-2.amazonaws.com";
    let target = "X-Amz-Target: DynamoDB_20120810.GetItem\r\n";
    // A target on a body that is not JSON does not name its action.
    let (bare, to) = at("POST /", ec2, "X-Amz-Target: Ec2.DescribeInstances\r\n");
    assert_eq!(verdict(&bare, &to, b"Action=TerminateInstances"), Use::Held);
    let plain = format!("{target}Content-Type: text/plain\r\n");
    let (plain, to) = at("POST /", dynamodb, &plain);
    assert_eq!(verdict(&plain, &to, b"{}"), Use::Held);
    // A header the rule reads that `Connection` would drop is held.
    for dropped in ["x-amz-target", "Content-Type"] {
        let extra = format!("{target}{JSON_TYPE}Connection: keep-alive, {dropped}\r\n");
        let (request, to) = at("POST /", dynamodb, &extra);
        assert_eq!(verdict(&request, &to, b"{}"), Use::Held, "{dropped}");
    }
    let (kept, to) = at("POST /", dynamodb, &format!("{target}{JSON_TYPE}"));
    assert_eq!(verdict(&kept, &to, b"{}"), Use::Lend);
}
