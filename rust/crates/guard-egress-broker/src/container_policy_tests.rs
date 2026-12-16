use super::*;
use serde_json::json;

pub(super) const SESSION: &str = "session-synthetic";

pub(super) fn inside(path: &str) -> bool {
    path == "/work/project" || path.starts_with("/work/project/")
}

/// A create with these host settings; a container joins no network unless
/// the settings name one.
pub(super) fn create_with(mut host: Value) -> Decision {
    if host.get("NetworkMode").is_none() {
        host["NetworkMode"] = json!("none");
    }
    let body = serde_json::to_vec(&json!({"Image": "example/app", "HostConfig": host})).unwrap();
    decide("POST", "/v1.43/containers/create", &body, SESSION, &inside)
}

pub(super) fn created(decision: Decision) -> (Value, Vec<(Kind, String)>) {
    match decision {
        Decision::Create { body, owned } => (serde_json::from_slice(&body).unwrap(), owned),
        other => panic!("expected a create, got {other:?}"),
    }
}

#[test]
fn the_version_prefix_and_query_come_off_the_path() {
    assert_eq!(
        split_target("/v1.43/containers/json?all=1"),
        Some(("/containers/json", "all=1"))
    );
    assert_eq!(split_target("/version"), Some(("/version", "")));
    assert_eq!(split_target("/volumes"), Some(("/volumes", "")));
    assert_eq!(split_target("/v1.43"), Some(("/", "")));
    for target in [
        "http://example.com/",
        "/v1.43/containers/../info",
        "/containers/%2e%2e/json",
        "/containers//json",
    ] {
        assert_eq!(split_target(target), None, "{target}");
    }
}

#[test]
fn reads_pass_and_container_reads_need_the_session() {
    for target in [
        "/_ping",
        "/v1.43/version",
        "/v1.43/info",
        "/v1.43/containers/json?all=1",
        "/v1.43/images/json",
        "/v1.43/images/example/app:1/json",
        "/v1.43/volumes",
        "/v1.43/networks/abc",
    ] {
        assert_eq!(
            decide("GET", target, b"", SESSION, &inside),
            Decision::Pass,
            "{target}"
        );
    }
    assert_eq!(
        decide(
            "GET",
            "/v1.43/containers/abc/logs?stdout=1",
            b"",
            SESSION,
            &inside
        ),
        Decision::Owned(Kind::Container, "abc".to_owned())
    );
    for target in [
        "/v1.43/images/search?term=registry.example.test/data",
        "/images/search?term=app",
    ] {
        assert!(
            matches!(
                decide("GET", target, b"", SESSION, &inside),
                Decision::Held(_)
            ),
            "{target}"
        );
    }
    assert_eq!(
        decide("GET", "/v1.43/plugins", b"", SESSION, &inside),
        Decision::Held("container.unknown")
    );
}

#[test]
fn a_plain_create_is_labelled_and_passes() {
    let (body, owned) = created(create_with(json!({
        "Binds": ["/work/project:/src", "/work/project/cache:/cache:ro"],
        "Mounts": [{"Type": "tmpfs", "Target": "/scratch"}],
        "NetworkMode": "none",
        "SecurityOpt": ["no-new-privileges"],
    })));
    assert_eq!(body["Labels"][SESSION_LABEL], SESSION);
    assert_eq!(body["Image"], "example/app");
    assert!(owned.is_empty());
}

#[test]
fn a_mount_outside_the_roots_is_held() {
    for host in [
        json!({"Binds": ["/:/host"]}),
        json!({"Binds": ["/work/other:/src"]}),
        json!({"Binds": ["/work/project/../other:/src"]}),
        json!({"Binds": ["/var/run/docker.sock:/var/run/docker.sock"]}),
        json!({"Mounts": [{"Type": "bind", "Source": "/etc", "Target": "/etc"}]}),
        json!({"Mounts": [{"Type": "bind", "Source": "/work/project", "Target": "/src",
            "BindOptions": {"Propagation": "rshared"}}]}),
        json!({"Mounts": [{"Type": "npipe", "Source": "x", "Target": "/x"}]}),
        json!({"Mounts": [{"Type": "volume", "Source": "data", "Target": "/d",
            "VolumeOptions": {"DriverConfig": {"Name": "local", "Options": {"device": "/"}}}}]}),
        json!({"VolumesFrom": ["other"]}),
    ] {
        assert_eq!(
            create_with(host.clone()),
            Decision::Held(match () {
                _ if host.to_string().contains("DriverConfig") => "container.volume",
                _ => "container.mount",
            }),
            "{host}"
        );
    }
}

#[test]
fn host_powers_are_held() {
    let cases = [
        (json!({"Privileged": true}), "container.privileged"),
        (json!({"NetworkMode": "host"}), "container.host_namespace"),
        (
            json!({"NetworkMode": "container:other"}),
            "container.host_namespace",
        ),
        (json!({"PidMode": "host"}), "container.host_namespace"),
        (json!({"IpcMode": "host"}), "container.host_namespace"),
        (json!({"UTSMode": "host"}), "container.host_namespace"),
        (json!({"UsernsMode": "host"}), "container.host_namespace"),
        (json!({"CgroupnsMode": "host"}), "container.host_namespace"),
        (
            json!({"Devices": [{"PathOnHost": "/dev/sda"}]}),
            "container.device",
        ),
        (json!({"CapAdd": ["SYS_ADMIN"]}), "container.capability"),
        (
            json!({"SecurityOpt": ["seccomp=unconfined"]}),
            "container.security",
        ),
        (
            json!({"SecurityOpt": ["apparmor=unconfined"]}),
            "container.security",
        ),
        (
            json!({"Sysctls": {"kernel.core_pattern": "x"}}),
            "container.security",
        ),
        (json!({"MaskedPaths": []}), "container.security"),
        (json!({"CgroupParent": "/"}), "container.cgroup"),
        (json!({"Runtime": "custom"}), "container.runtime"),
        (json!({"PublishAllPorts": true}), "container.public_port"),
    ];
    for (host, class) in cases {
        assert_eq!(create_with(host.clone()), Decision::Held(class), "{host}");
    }
    // Settings the box may keep.
    let (_, owned) = created(create_with(json!({
        "IpcMode": "private",
        "CgroupnsMode": "private",
        "Sysctls": {"net.ipv4.ip_unprivileged_port_start": "0"},
        "CapDrop": ["ALL"],
    })));
    assert!(owned.is_empty());
}

#[test]
fn published_ports_listen_on_loopback() {
    let (body, _) = created(create_with(json!({
        "PortBindings": {"8080/tcp": [{"HostPort": "8080"}, {"HostIp": "::1", "HostPort": "8081"}]}
    })));
    let bindings = &body["HostConfig"]["PortBindings"]["8080/tcp"];
    assert_eq!(bindings[0]["HostIp"], "127.0.0.1");
    assert_eq!(bindings[1]["HostIp"], "::1");
    assert_eq!(
        create_with(json!({"PortBindings": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "80"}]}})),
        Decision::Held("container.public_port")
    );
}

#[test]
fn named_volumes_and_networks_must_be_the_sessions() {
    let (_, owned) = created(create_with(json!({
        "Binds": ["cache:/cache"],
        "Mounts": [{"Type": "volume", "Source": "data", "Target": "/d"},
                   {"Type": "volume", "Target": "/anon"}],
        "NetworkMode": "project_net",
    })));
    assert_eq!(
        owned,
        vec![
            (Kind::Volume, "cache".to_owned()),
            (Kind::Volume, "data".to_owned()),
            (Kind::Network, "project_net".to_owned()),
        ]
    );
}

#[test]
fn lifecycle_and_deletes_need_the_session() {
    for (method, target) in [
        ("POST", "/v1.43/containers/abc/kill?signal=TERM"),
        ("POST", "/v1.43/containers/abc/attach?stream=1"),
        ("DELETE", "/v1.43/containers/abc?force=1"),
        ("PUT", "/v1.43/containers/abc/archive?path=/src"),
    ] {
        assert_eq!(
            decide(method, target, b"", SESSION, &inside),
            Decision::Owned(Kind::Container, "abc".to_owned()),
            "{method} {target}"
        );
    }
    for target in [
        "/v1.43/containers/abc/start",
        "/v1.43/containers/abc/restart",
    ] {
        assert_eq!(
            decide("POST", target, b"", SESSION, &inside),
            Decision::Start("abc".to_owned()),
            "{target}"
        );
    }
    assert_eq!(
        decide("DELETE", "/v1.43/volumes/data", b"", SESSION, &inside),
        Decision::Owned(Kind::Volume, "data".to_owned())
    );
    assert_eq!(
        decide(
            "POST",
            "/v1.43/containers/abc/update",
            b"{}",
            SESSION,
            &inside
        ),
        Decision::Held("container.unknown")
    );
}

#[test]
fn exec_is_screened_and_its_start_needs_the_session() {
    let body = serde_json::to_vec(&json!({"Cmd": ["ls"]})).unwrap();
    assert_eq!(
        decide(
            "POST",
            "/v1.43/containers/abc/exec",
            &body,
            SESSION,
            &inside
        ),
        Decision::Owned(Kind::Container, "abc".to_owned())
    );
    let body = serde_json::to_vec(&json!({"Cmd": ["ls"], "Privileged": true})).unwrap();
    assert_eq!(
        decide(
            "POST",
            "/v1.43/containers/abc/exec",
            &body,
            SESSION,
            &inside
        ),
        Decision::Held("container.privileged")
    );
    assert_eq!(
        decide("POST", "/v1.43/exec/def/start", b"{}", SESSION, &inside),
        Decision::Owned(Kind::Exec, "def".to_owned())
    );
    assert_eq!(
        decide("POST", "/v1.43/exec/def/resize?h=1", b"", SESSION, &inside),
        Decision::Owned(Kind::Exec, "def".to_owned())
    );
}

#[test]
fn images_pull_but_never_tag_push_or_build() {
    assert_eq!(
        decide(
            "POST",
            "/v1.43/images/create?fromImage=example/app&tag=1",
            b"",
            SESSION,
            &inside
        ),
        Decision::Registry("docker.io".to_owned())
    );
    assert_eq!(
        decide(
            "POST",
            "/v1.43/images/create?fromSrc=-",
            b"",
            SESSION,
            &inside
        ),
        Decision::Held("container.image_import")
    );
    assert_eq!(
        decide(
            "POST",
            "/v1.43/images/example/app/tag?repo=x",
            b"",
            SESSION,
            &inside
        ),
        Decision::Held("container.image_tag")
    );
    assert_eq!(
        decide(
            "POST",
            "/v1.43/images/example/app/push",
            b"",
            SESSION,
            &inside
        ),
        Decision::Held("container.image_push")
    );
    for target in ["/v1.43/build", "/session", "/grpc"] {
        assert_eq!(
            decide("POST", target, b"", SESSION, &inside),
            Decision::Held("container.build"),
            "{target}"
        );
    }
    assert_eq!(
        decide("DELETE", "/v1.43/images/example/app", b"", SESSION, &inside),
        Decision::Held("container.image_remove")
    );
}

#[test]
fn networks_and_volumes_are_created_plain_and_labelled() {
    let body = serde_json::to_vec(&json!({"Name": "project_net"})).unwrap();
    let (spec, _) = created(decide(
        "POST",
        "/v1.43/networks/create",
        &body,
        SESSION,
        &inside,
    ));
    assert_eq!(spec["Labels"][SESSION_LABEL], SESSION);
    // A session network has no route out, whatever the box asked for.
    assert_eq!(spec["Internal"], true);
    let body = serde_json::to_vec(&json!({"Name": "n", "Internal": false})).unwrap();
    let (spec, _) = created(decide(
        "POST",
        "/v1.43/networks/create",
        &body,
        SESSION,
        &inside,
    ));
    assert_eq!(spec["Internal"], true);
    let body = serde_json::to_vec(&json!({"Name": "data", "Driver": "local"})).unwrap();
    let (spec, _) = created(decide(
        "POST",
        "/v1.43/volumes/create",
        &body,
        SESSION,
        &inside,
    ));
    assert_eq!(spec["Labels"][SESSION_LABEL], SESSION);
    for (target, spec, class) in [
        (
            "/v1.43/networks/create",
            json!({"Name": "n", "Driver": "macvlan"}),
            "container.network",
        ),
        (
            "/v1.43/networks/create",
            json!({"Name": "n", "ConfigFrom": {"Network": "x"}}),
            "container.network",
        ),
        (
            "/v1.43/volumes/create",
            json!({"Name": "v", "DriverOpts": {"device": "/"}}),
            "container.volume",
        ),
        (
            "/v1.43/volumes/create",
            json!({"Name": "v", "Driver": "nfs"}),
            "container.volume",
        ),
    ] {
        let body = serde_json::to_vec(&spec).unwrap();
        assert_eq!(
            decide("POST", target, &body, SESSION, &inside),
            Decision::Held(class),
            "{spec}"
        );
    }
}

#[test]
fn a_session_label_the_box_wrote_is_replaced() {
    let body = serde_json::to_vec(&json!({
        "Image": "example/app",
        "HostConfig": {"NetworkMode": "none"},
        "Labels": {SESSION_LABEL: "another-session", "app": "x"},
    }))
    .unwrap();
    let (spec, _) = created(decide(
        "POST",
        "/containers/create",
        &body,
        SESSION,
        &inside,
    ));
    assert_eq!(spec["Labels"][SESSION_LABEL], SESSION);
    assert_eq!(spec["Labels"]["app"], "x");
}

#[test]
fn unreadable_and_unknown_requests_are_held() {
    assert_eq!(
        decide("POST", "/containers/create", b"not json", SESSION, &inside),
        Decision::Held("container.unreadable")
    );
    assert_eq!(
        decide("POST", "/containers/create", b"[]", SESSION, &inside),
        Decision::Held("container.unreadable")
    );
    assert_eq!(
        decide("POST", "/v1.43/containers/prune", b"", SESSION, &inside),
        Decision::Held("container.prune")
    );
    assert_eq!(
        decide("POST", "/v1.43/plugins/pull", b"", SESSION, &inside),
        Decision::Held("container.unknown")
    );
    assert_eq!(
        decide("PATCH", "/v1.43/containers/abc", b"", SESSION, &inside),
        Decision::Held("container.unknown")
    );
}

#[test]
fn an_image_create_with_a_body_is_held_whatever_its_query() {
    // The engine reads `fromImage` and `fromSrc` from a form body first.
    for body in [
        &b"fromImage=registry.example.test/app"[..],
        b"fromImage=&fromSrc=-",
    ] {
        assert_eq!(
            decide(
                "POST",
                "/v1.43/images/create?fromImage=app",
                body,
                SESSION,
                &inside
            ),
            Decision::Held("container.unreadable")
        );
    }
}

#[test]
fn an_image_export_is_held_and_an_inspect_still_reads() {
    for target in [
        "/v1.43/images/example/app/get",
        "/v1.43/images/get?names=example/app",
    ] {
        assert_eq!(
            decide("GET", target, b"", SESSION, &inside),
            Decision::Held("container.image_export"),
            "{target}"
        );
    }
    assert_eq!(
        decide(
            "GET",
            "/v1.43/images/example/app/json",
            b"",
            SESSION,
            &inside
        ),
        Decision::Pass
    );
}
