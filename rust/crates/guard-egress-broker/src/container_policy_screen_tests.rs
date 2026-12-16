use super::tests::{create_with, created, inside, SESSION};
use super::*;
use serde_json::json;

#[test]
fn a_container_on_a_network_with_a_route_out_is_held() {
    for host in [
        json!({"NetworkMode": "bridge"}),
        json!({"NetworkMode": "default"}),
        json!({"NetworkMode": ""}),
    ] {
        assert_eq!(
            create_with(host.clone()),
            Decision::Held("container.network_egress"),
            "{host}"
        );
    }
    let body = serde_json::to_vec(&json!({"Image": "example/app"})).unwrap();
    assert_eq!(
        decide("POST", "/v1.43/containers/create", &body, SESSION, &inside),
        Decision::Held("container.network_egress")
    );
}

#[test]
fn every_network_the_create_attaches_must_be_the_sessions() {
    let body = serde_json::to_vec(&json!({
        "Image": "example/app",
        "HostConfig": {"NetworkMode": "none"},
        "NetworkingConfig": {"EndpointsConfig": {"other_net": {}}},
    }))
    .unwrap();
    let (_, owned) = created(decide(
        "POST",
        "/v1.43/containers/create",
        &body,
        SESSION,
        &inside,
    ));
    assert_eq!(owned, vec![(Kind::Network, "other_net".to_owned())]);
    for network in ["bridge", "host"] {
        let body = serde_json::to_vec(&json!({
            "Image": "example/app",
            "HostConfig": {"NetworkMode": "none"},
            "NetworkingConfig": {"EndpointsConfig": {network: {}}},
        }))
        .unwrap();
        assert!(matches!(
            decide("POST", "/v1.43/containers/create", &body, SESSION, &inside),
            Decision::Held(_)
        ));
    }
}

#[test]
fn another_spelling_of_a_screened_field_is_held() {
    for body in [
        json!({"Image": "example/app", "HostConfig": {"NetworkMode": "none", "privileged": true}}),
        json!({"Image": "example/app", "hostconfig": {"Binds": ["/:/host"]}}),
        json!({"Image": "example/app", "HostConfig": {"NetworkMode": "none", "Bind\u{17f}": ["/:/host"]}}),
        json!({"Image": "example/app", "HostConfig": {"NetworkMode": "none"}, "labels": {}}),
    ] {
        let bytes = serde_json::to_vec(&body).unwrap();
        assert_eq!(
            decide("POST", "/v1.43/containers/create", &bytes, SESSION, &inside),
            Decision::Held("container.unreadable"),
            "{body}"
        );
    }
    let exec = serde_json::to_vec(&json!({"Cmd": ["ls"], "privileged": true})).unwrap();
    assert_eq!(
        decide(
            "POST",
            "/v1.43/containers/abc/exec",
            &exec,
            SESSION,
            &inside
        ),
        Decision::Held("container.unreadable")
    );
    // A label is the person's data, whatever its name.
    let (body, _) = created(create_with(json!({})));
    let mut body = body;
    body["Labels"] = json!({"privileged": "yes"});
    let bytes = serde_json::to_vec(&body).unwrap();
    assert!(matches!(
        decide("POST", "/v1.43/containers/create", &bytes, SESSION, &inside),
        Decision::Create { .. }
    ));
}

#[test]
fn an_encoded_import_key_is_still_an_import() {
    for target in [
        "/v1.43/images/create?%66romSrc=http://example.invalid/a.tar",
        "/v1.43/images/create?fromsrc=-",
        "/v1.43/images/create?fromImage=x;fromSrc=-",
        "/v1.43/images/create?%zz=1",
    ] {
        assert_eq!(
            decide("POST", target, b"", SESSION, &inside),
            Decision::Held("container.image_import"),
            "{target}"
        );
    }
    assert_eq!(
        decide(
            "POST",
            "/v1.43/images/create?fromImage=example%2Fapp&tag=1",
            b"",
            SESSION,
            &inside
        ),
        Decision::Pass
    );
}

#[test]
fn a_start_rechecks_every_bind_source() {
    let inspect = json!({"HostConfig": {
        "Binds": ["/work/project/src:/src"],
        "Mounts": [{"Type": "bind", "Source": "/work/project/data", "Target": "/d"}],
    }});
    assert!(mounts_inside(&inspect, &inside));
    let moved = json!({"HostConfig": {"Binds": ["/elsewhere:/src"]}});
    assert!(!mounts_inside(&moved, &inside));
    let mounted = json!({"HostConfig": {
        "Mounts": [{"Type": "bind", "Source": "/elsewhere", "Target": "/d"}],
    }});
    assert!(!mounts_inside(&mounted, &inside));
    assert!(!mounts_inside(&json!({}), &inside));
}
