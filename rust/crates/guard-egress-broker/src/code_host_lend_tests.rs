use super::*;

const OWNER: &str = "example-owner";
const REPO: &str = "example-repo";
const NODE: &str = "R_kgDOExample01";

fn scope() -> Scope {
    let mut scope = Scope::default();
    scope.add(OWNER, REPO, None);
    scope
}

fn graphql(query: &str, variables: &str) -> Vec<u8> {
    format!(
        r#"{{"query":{},"variables":{variables}}}"#,
        serde_json::json!(query)
    )
    .into_bytes()
}

const REPOSITORY_INFO: &str =
    "query RepositoryInfo($owner: String!, $name: String!) { repository(owner: $owner, name: $name) { id name } }";
const CREATE_PULL: &str =
    "mutation PullRequestCreate($input: CreatePullRequestInput!) { createPullRequest(input: $input) { pullRequest { url } } }";

fn variables() -> String {
    format!(r#"{{"owner":"{OWNER}","name":"{REPO}"}}"#)
}

#[test]
fn routine_reads_and_pull_requests_borrow_the_token() {
    let scope = scope();
    let target = format!("/repos/{OWNER}/{REPO}/pulls");
    for (method, target, body) in [
        ("GET", "/user".to_owned(), Vec::new()),
        ("GET", format!("/repos/{OWNER}/{REPO}"), Vec::new()),
        (
            "POST",
            target.clone(),
            br#"{"title":"t","head":"h","base":"main"}"#.to_vec(),
        ),
        (
            "POST",
            "/graphql".to_owned(),
            graphql(REPOSITORY_INFO, &variables()),
        ),
    ] {
        let verdict = verdict(&scope, method, &target, &body);
        assert_eq!(
            verdict.usage,
            Use::Lend,
            "{method} {target}: {}",
            verdict.reason
        );
    }
}

#[test]
fn every_other_write_is_held_and_a_refused_read_goes_bare() {
    let scope = scope();
    for (method, target, body) in [
        (
            "PUT",
            format!("/repos/{OWNER}/{REPO}/pulls/1/merge"),
            b"{}".to_vec(),
        ),
        ("DELETE", format!("/repos/{OWNER}/{REPO}"), Vec::new()),
        (
            "POST",
            format!("/repos/{OWNER}/{REPO}/hooks"),
            b"{}".to_vec(),
        ),
        (
            "PATCH",
            format!("/repos/{OWNER}/{REPO}"),
            br#"{"private":false}"#.to_vec(),
        ),
        (
            "POST",
            "/repos/another-owner/another-repo/pulls".to_owned(),
            b"{}".to_vec(),
        ),
        // Admitted by the policy, but not a routine write: held.
        (
            "POST",
            "/user/repos".to_owned(),
            br#"{"name":"fresh"}"#.to_vec(),
        ),
        (
            "PUT",
            format!("/repos/{OWNER}/{REPO}/contents/a.txt"),
            b"{}".to_vec(),
        ),
        (
            "POST",
            "/graphql".to_owned(),
            graphql("query IssueList { viewer { login } }", "{}"),
        ),
    ] {
        let verdict = verdict(&scope, method, &target, &body);
        assert_eq!(
            verdict.usage,
            Use::Held,
            "{method} {target}: {}",
            verdict.reason
        );
    }
    let foreign = verdict(&scope, "GET", "/repos/another-owner/another-repo", &[]);
    assert_eq!(foreign.usage, Use::Pass);
    assert_eq!(foreign.learning, None);
}

#[test]
fn a_pull_request_by_node_id_needs_the_node_the_code_host_named() {
    let mut scope = scope();
    let input = format!(
        r#"{{"input":{{"repositoryId":"{NODE}","baseRefName":"main","headRefName":"h","title":"t"}}}}"#
    );
    let create = graphql(CREATE_PULL, &input);
    assert_eq!(
        verdict(&scope, "POST", "/graphql", &create).usage,
        Use::Held
    );

    let read = graphql(REPOSITORY_INFO, &variables());
    let found = verdict(&scope, "POST", "/graphql", &read);
    let learning = found
        .learning
        .expect("an owned repository read names its node");
    let answer = format!(r#"{{"data":{{"repository":{{"id":"{NODE}","name":"{REPO}"}}}}}}"#);
    assert!(learn(&mut scope, &learning, answer.as_bytes()));
    assert_eq!(scope.node(OWNER, REPO), Some(NODE));
    assert_eq!(
        verdict(&scope, "POST", "/graphql", &create).usage,
        Use::Lend
    );
    // Known now: nothing more to learn.
    assert_eq!(verdict(&scope, "POST", "/graphql", &read).learning, None);
}

#[test]
fn a_rest_read_teaches_the_node_only_for_the_same_repository() {
    let mut scope = scope();
    let target = format!("/repos/{OWNER}/{REPO}");
    let learning = verdict(&scope, "GET", &target, &[]).learning.unwrap();
    let other = r#"{"name":"another-repo","owner":{"login":"example-owner"},"node_id":"R_other"}"#;
    assert!(!learn(&mut scope, &learning, other.as_bytes()));
    let same = format!(r#"{{"name":"{REPO}","owner":{{"login":"{OWNER}"}},"node_id":"{NODE}"}}"#);
    assert!(learn(&mut scope, &learning, same.as_bytes()));
    assert_eq!(scope.node(OWNER, REPO), Some(NODE));
}

#[test]
fn an_aliased_or_fragmented_query_teaches_nothing() {
    let scope = scope();
    for query in [
        "query RepositoryInfo($owner: String!, $name: String!) { repository(owner: $owner, name: $name) { id: name } }",
        "query RepositoryInfo($owner: String!, $name: String!) { repository: repository(owner: $owner, name: $name) { id } }",
        "query RepositoryInfo($owner: String!, $name: String!) { repository(owner: $owner, name: $name) { ...R } } fragment R on Repository { id }",
        "query RepositoryInfo { viewer { id } }",
    ] {
        let verdict = verdict(&scope, "POST", "/graphql", &graphql(query, &variables()));
        assert_eq!(verdict.learning, None, "{query}");
    }
}

#[test]
fn the_relay_learns_from_a_whole_identity_answer_and_sends_it_unchanged() {
    for response in [
        b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"id\":\"x\"}\n".to_vec(),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"id\"\r\n6\r\n:\"x\"}\n\r\n0\r\n\r\n".to_vec(),
    ] {
        let mut sent = Vec::new();
        let mut seen = None;
        let (total, stopped) =
            relay(&mut response.as_slice(), &mut sent, &KnownSecrets::default(), |body| {
                seen = Some(body.to_vec());
            });
        assert_eq!(sent, response);
        assert_eq!(total, response.len() as u64);
        assert!(!stopped);
        assert_eq!(seen.as_deref(), Some(&b"{\"id\":\"x\"}\n"[..]));
    }
    for response in [
        &b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\n{}"[..],
        &b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n\x1f\x8b"[..],
    ] {
        let mut sent = Vec::new();
        let mut called = false;
        relay(
            &mut &response[..],
            &mut sent,
            &KnownSecrets::default(),
            |_| called = true,
        );
        assert_eq!(sent, response);
        assert!(!called);
    }
}

#[test]
fn an_answer_that_echoes_a_lent_value_stops_before_it_and_teaches_nothing() {
    let lent = b"synthetic-lent-value-for-relay-0001";
    let mut known = KnownSecrets::default();
    assert!(known.register(lent));
    let mut small = b"HTTP/1.1 200 OK\r\nContent-Length: 47\r\n\r\n{\"echo\":\"".to_vec();
    small.extend_from_slice(lent);
    small.extend_from_slice(b"\"}");
    let mut large = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
    large.resize(MAX_LEARNED_RESPONSE + 100, b'a');
    large.extend_from_slice(lent);
    for response in [small, large] {
        let mut sent = Vec::new();
        let mut called = false;
        let (_, stopped) = relay(&mut response.as_slice(), &mut sent, &known, |_| {
            called = true
        });
        assert!(stopped);
        assert!(!sent.windows(lent.len()).any(|window| window == lent));
        assert!(!called);
    }
}

#[test]
fn a_large_answer_streams_on_unread() {
    let mut response = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
    response.resize(MAX_LEARNED_RESPONSE + 100, b'a');
    let mut sent = Vec::new();
    let mut called = false;
    let (total, _) = relay(
        &mut response.as_slice(),
        &mut sent,
        &KnownSecrets::default(),
        |_| called = true,
    );
    assert_eq!(total, response.len() as u64);
    assert_eq!(sent.len(), response.len());
    assert!(!called);
}
