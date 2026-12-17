use std::collections::BTreeSet;

use base64::{engine::general_purpose::STANDARD, Engine};
use guard_contracts::CredentialFamilyV1;
use guard_egress_broker::authority::{pem, Authority};
use guard_egress_broker::Host;

use super::*;

const SERVER: &str = "api.cluster.example.test";
const TOKEN: &str = "synthetic-cluster-token-0123456789";

fn authority_data() -> String {
    STANDARD.encode(Authority::generate().unwrap().certificate_pem())
}

/// A configuration whose current context is `cluster_extra` / `user`.
fn config(server: &str, cluster_extra: &str, user: &str) -> String {
    format!(
        "apiVersion: v1\nkind: Config\ncurrent-context: work\n\
         clusters:\n- name: work-cluster\n  cluster:\n    server: {server}\n    \
         certificate-authority-data: {}\n{cluster_extra}\
         users:\n- name: work-user\n  user:\n{user}\
         contexts:\n- name: work\n  context:\n    cluster: work-cluster\n    user: work-user\n",
        authority_data()
    )
}

fn token_user() -> String {
    format!("    token: {TOKEN}\n")
}

#[test]
fn a_static_token_for_a_named_server_is_lent() {
    let text = config(&format!("https://{SERVER}:6443"), "", &token_user());
    let cluster = from_text(&text).unwrap();
    assert_eq!(cluster.host(), &Host::Name(SERVER.to_owned()));
    assert_eq!(cluster.port(), 6443);
    let text = config(&format!("https://{SERVER}"), "", &token_user());
    assert_eq!(from_text(&text).unwrap().port(), 443);
}

#[test]
fn an_inline_client_certificate_is_lent() {
    let client = Authority::generate().unwrap();
    let user = format!(
        "    client-certificate-data: {}\n    client-key-data: {}\n",
        STANDARD.encode(client.certificate_pem()),
        STANDARD.encode(pem("PRIVATE KEY", &client.key_der())),
    );
    assert!(from_text(&config(&format!("https://{SERVER}:6443"), "", &user)).is_some());
}

#[test]
fn a_context_the_broker_cannot_check_lends_nothing() {
    let server = format!("https://{SERVER}:6443");
    let refused_users = [
        "    exec:\n      command: synthetic-login\n".to_owned(),
        "    auth-provider:\n      name: synthetic\n".to_owned(),
        "    tokenFile: /synthetic/token\n".to_owned(),
        format!("    token: {TOKEN}\n    as: someone-else\n"),
        "    username: synthetic\n    password: synthetic\n".to_owned(),
        "    client-certificate: /synthetic/cert.pem\n    client-key: /synthetic/key.pem\n"
            .to_owned(),
        format!(
            "    token: {TOKEN}\n    client-certificate-data: eA==\n    client-key-data: eA==\n"
        ),
        String::new(),
    ];
    for user in &refused_users {
        assert!(from_text(&config(&server, "", user)).is_none(), "{user}");
    }
    for extra in [
        "    insecure-skip-tls-verify: true\n",
        "    proxy-url: http://proxy.example.test:3128\n",
        "    tls-server-name: other.example.test\n",
        "    certificate-authority: /synthetic/ca.pem\n",
    ] {
        assert!(
            from_text(&config(&server, extra, &token_user())).is_none(),
            "{extra}"
        );
    }
}

#[test]
fn a_server_off_a_plain_named_host_lends_nothing() {
    for server in [
        "http://api.cluster.example.test:6443",
        "https://192.0.2.10:6443",
        "https://127.0.0.1:6443",
        "https://localhost:6443",
        "https://api.cluster.example.test:6443/prefix",
        "https://user@api.cluster.example.test:6443",
    ] {
        assert!(
            from_text(&config(server, "", &token_user())).is_none(),
            "{server}"
        );
    }
}

#[test]
fn a_missing_or_ambiguous_context_lends_nothing() {
    let text = config(&format!("https://{SERVER}:6443"), "", &token_user());
    assert!(from_text(&text.replace("current-context: work", "current-context: other")).is_none());
    let doubled = text.replace(
        "contexts:\n",
        "contexts:\n- name: work\n  context:\n    cluster: work-cluster\n    user: work-user\n",
    );
    assert!(from_text(&doubled).is_none());
    assert!(from_text("not: [a, config").is_none());
}

#[test]
fn only_the_home_folder_file_is_read_and_only_when_asked() {
    let home = tempfile::tempdir().unwrap();
    std::fs::create_dir(home.path().join(".kube")).unwrap();
    let text = config(&format!("https://{SERVER}:6443"), "", &token_user());
    std::fs::write(home.path().join(".kube/config"), text).unwrap();
    assert!(lend(home.path()).is_some());
    let asked = BTreeSet::from([CredentialFamilyV1::ClusterApi]);
    let lent = lend_tools(Credentials::default(), &asked, home.path(), home.path());
    assert!(lent.cluster().is_some());
    assert!(lent.known().found_in(TOKEN.as_bytes()));
    let unasked = BTreeSet::from([CredentialFamilyV1::GitHttps]);
    assert!(
        lend_tools(Credentials::default(), &unasked, home.path(), home.path())
            .cluster()
            .is_none()
    );
}

#[test]
fn the_namespace_comes_from_the_same_configuration_as_the_credential() {
    let text = config(&format!("https://{SERVER}:6443"), "", &token_user());
    assert_eq!(from_text(&text).unwrap().namespace(), None);
    let named = format!("{text}    namespace: team-one\n");
    assert_eq!(from_text(&named).unwrap().namespace(), Some("team-one"));
    for odd in ["Team", "-one", "a/b"] {
        let named = format!("{text}    namespace: \"{odd}\"\n");
        assert_eq!(from_text(&named).unwrap().namespace(), None, "{odd}");
    }
}
