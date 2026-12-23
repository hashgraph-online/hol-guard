use super::*;
use crate::authority::{pem, Authority};
use crate::request::parse_head;

const SERVER: &str = "api.cluster.example.test";
const TOKEN: &str = "synthetic-cluster-token-0123456789";

fn head(text: &str) -> Head {
    parse_head(format!("{text}\r\n\r\n").as_bytes()).unwrap()
}

fn get(target: &str) -> Use {
    verdict(
        &head(&format!("GET {target} HTTP/1.1\r\nHost: {SERVER}:6443")),
        b"",
    )
}

fn authority_pem() -> String {
    Authority::generate().unwrap().certificate_pem()
}

#[test]
fn reads_of_the_api_are_lent() {
    for target in [
        "/api/v1/namespaces/default/pods",
        "/api/v1/namespaces/default/pods/web-0/log?container=app",
        "/apis/apps/v1/namespaces/default/deployments?watch=1",
        "/api",
        "/version",
        "/openapi/v3",
        "/readyz",
        "/api/v1/namespaces/default/pods/proxy",
        "/apis/apps/v1/namespaces/default/deployments/proxy",
        "/api/v1/namespaces/secrets",
        "/api/v1/namespaces/default/configmaps/exec",
    ] {
        assert_eq!(get(target), Use::Lend, "{target}");
    }
    let head = head(&format!("HEAD /api/v1/nodes HTTP/1.1\r\nHost: {SERVER}"));
    assert_eq!(verdict(&head, b""), Use::Lend);
}

#[test]
fn secrets_channels_and_odd_paths_are_held() {
    for target in [
        "/api/v1/secrets",
        "/api/v1/namespaces/default/secrets/app-config",
        "/api/v1/namespaces/default/pods/web-0/exec?command=sh",
        "/api/v1/namespaces/default/pods/web-0/attach",
        "/api/v1/namespaces/default/pods/web-0/portforward",
        "/api/v1/namespaces/default/services/web:80/proxy/",
        "/api/v1/nodes/node-1/proxy/metrics",
        "/api/v1/watch/namespaces/default/secrets",
        "/api/v1/proxy/namespaces/default/services/web/",
        "/apis/apps/v1/namespaces/default/deployments/web/proxy",
        "/api/v1/namespaces/default/secr%65ts",
        "/api/v1/namespaces/default/pods/../secrets",
        "/api//v1/pods",
        "/apisx/v1",
        "/metrics",
        "/",
    ] {
        assert_eq!(get(target), Use::Held, "{target}");
    }
}

#[test]
fn writes_upgrades_impersonation_and_bodies_are_held() {
    let pods = "/api/v1/namespaces/default/pods";
    for method in ["POST", "PUT", "PATCH", "DELETE"] {
        let request = head(&format!("{method} {pods} HTTP/1.1\r\nHost: {SERVER}"));
        assert_eq!(verdict(&request, b""), Use::Held, "{method}");
    }
    for extra in [
        "Upgrade: websocket\r\nConnection: Upgrade",
        "Connection: keep-alive, upgrade",
        "Impersonate-User: cluster-admin",
        "Impersonate-Group: system:masters",
    ] {
        let request = head(&format!("GET {pods} HTTP/1.1\r\nHost: {SERVER}\r\n{extra}"));
        assert_eq!(verdict(&request, b""), Use::Held, "{extra}");
    }
    let request = head(&format!("GET {pods} HTTP/1.1\r\nHost: {SERVER}"));
    assert_eq!(verdict(&request, b"{}"), Use::Held);
}

#[test]
fn a_cluster_needs_a_named_remote_server_and_its_authority() {
    let token = || ClusterAuthentication::Token(TOKEN.to_owned());
    let authority = authority_pem();
    let cluster = Cluster::new(SERVER, 6443, authority.as_bytes(), token()).unwrap();
    assert_eq!(cluster.host(), &Host::Name(SERVER.to_owned()));
    assert_eq!(cluster.port(), 6443);
    assert!(cluster.lent().has_header());
    assert!(!format!("{cluster:?}").contains(TOKEN));
    for host in ["192.0.2.10", "localhost", "127.0.0.1", "bad host"] {
        assert!(
            Cluster::new(host, 6443, authority.as_bytes(), token()).is_none(),
            "{host}"
        );
    }
    assert!(Cluster::new(SERVER, 0, authority.as_bytes(), token()).is_none());
    assert!(Cluster::new(SERVER, 6443, b"", token()).is_none());
    assert!(Cluster::new(SERVER, 6443, b"not a certificate", token()).is_none());
    let spaced = ClusterAuthentication::Token("two words".to_owned());
    assert!(Cluster::new(SERVER, 6443, authority.as_bytes(), spaced).is_none());
}

#[test]
fn a_client_certificate_is_presented_and_adds_no_header() {
    let client = Authority::generate().unwrap();
    let certificate = ClusterAuthentication::Certificate {
        chain_pem: Zeroizing::new(client.certificate_pem().into_bytes()),
        key_pem: Zeroizing::new(pem("PRIVATE KEY", &client.key_der()).into_bytes()),
    };
    let authority = authority_pem();
    let cluster = Cluster::new(SERVER, 6443, authority.as_bytes(), certificate).unwrap();
    assert!(!cluster.lent().has_header());
    assert_eq!(cluster.lent().family(), CredentialFamilyV1::ClusterApi);
    let keyless = ClusterAuthentication::Certificate {
        chain_pem: Zeroizing::new(client.certificate_pem().into_bytes()),
        key_pem: Zeroizing::new(Vec::new()),
    };
    assert!(Cluster::new(SERVER, 6443, authority.as_bytes(), keyless).is_none());
}

#[test]
fn the_cluster_is_lent_on_its_own_port_only() {
    use crate::host::Destination;
    use crate::policy::{route, Context, Refusal, Route};
    use crate::{Credentials, PinSource};
    let authority = authority_pem();
    let token = ClusterAuthentication::Token(TOKEN.to_owned());
    let cluster = Cluster::new(SERVER, 6443, authority.as_bytes(), token).unwrap();
    let context = Context {
        credentials: Credentials::default().with_cluster(cluster),
        ..Context::default()
    };
    let at = |port| Destination {
        host: Host::Name(SERVER.to_owned()),
        port,
    };
    assert_eq!(
        route(&context, &at(6443)),
        Route::Credential(PinSource::ClusterConfiguration)
    );
    assert_eq!(route(&context, &at(443)), Route::Deny(Refusal::HeldEffect));
    assert!(context.credentials.known().found_in(TOKEN.as_bytes()));
    let lent = context.credentials.lent(&at(6443).host).unwrap();
    assert_eq!(lent.family(), CredentialFamilyV1::ClusterApi);
}

#[test]
fn a_host_already_lent_to_keeps_its_own_credential() {
    use crate::{Credentials, Lent};
    let registry = Lent::token(
        CredentialFamilyV1::PackageRegistry,
        "synthetic-registry-token-0123456789".to_owned(),
    )
    .unwrap();
    let host = Host::Name(SERVER.to_owned());
    let lent = std::collections::BTreeMap::from([(host.clone(), registry)]);
    let authority = authority_pem();
    let token = ClusterAuthentication::Token(TOKEN.to_owned());
    let cluster = Cluster::new(SERVER, 6443, authority.as_bytes(), token).unwrap();
    let credentials = Credentials::new(lent).with_cluster(cluster);
    assert!(credentials.cluster().is_none());
    let kept = credentials.lent(&host).unwrap();
    assert_eq!(kept.family(), CredentialFamilyV1::PackageRegistry);
}

/// A read the cluster rule lends also passes the effect classifier, so the
/// broker forwards it rather than holding it as an unknown effect.
#[test]
fn a_lent_read_passes_the_effect_classifier() {
    use crate::http_effect::{self, CredentialRequest, PackCatalog};
    let packs = PackCatalog::empty();
    for (method, target) in [
        ("GET", "/api/v1/nodes"),
        (
            "GET",
            "/apis/apps/v1/namespaces/default/deployments?watch=1",
        ),
        ("HEAD", "/api/v1/nodes"),
        ("GET", "/version"),
    ] {
        let usage = verdict(
            &head(&format!("{method} {target} HTTP/1.1\r\nHost: {SERVER}")),
            b"",
        );
        assert_eq!(usage, Use::Lend, "{target}");
        let request = CredentialRequest {
            family: CredentialFamilyV1::ClusterApi,
            usage,
            host: SERVER,
            method,
            target,
            body: b"",
            credential: true,
        };
        let effect = http_effect::credential(&packs, &request);
        assert_eq!(effect.id, "cluster.api.read", "{target}");
        assert!(effect.passes(), "{target}");
    }
    let usage = verdict(
        &head(&format!(
            "DELETE /api/v1/namespaces/default/pods/web-0 HTTP/1.1\r\nHost: {SERVER}"
        )),
        b"",
    );
    let request = CredentialRequest {
        family: CredentialFamilyV1::ClusterApi,
        usage,
        host: SERVER,
        method: "DELETE",
        target: "/api/v1/namespaces/default/pods/web-0",
        body: b"",
        credential: true,
    };
    assert!(!http_effect::credential(&PackCatalog::empty(), &request).passes());
}
