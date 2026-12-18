use super::*;

fn name(text: &str) -> Host {
    Host::Name(text.into())
}

#[test]
fn every_remote_spelling_yields_its_host() {
    for (remote, host) in [
        (
            "https://code.example.test/example-org/storefront.git",
            "code.example.test",
        ),
        (
            "ssh://git@code.example.test:2222/example-org/app.git",
            "code.example.test",
        ),
        (
            "git@Code.Example.TEST:example-org/app.git",
            "code.example.test",
        ),
        ("code.example.test:example-org/app.git", "code.example.test"),
        ("git://mirror.example.test/app", "mirror.example.test"),
    ] {
        assert_eq!(remote_host(remote), Some(name(host)), "{remote}");
    }
}

#[test]
fn local_remotes_name_no_host() {
    for remote in [
        "/srv/repos/app.git",
        "./sibling",
        "../a:b",
        "file:///srv/repos/app.git",
        "C:/repos/app",
        "",
    ] {
        assert_eq!(remote_host(remote), None, "{remote}");
    }
}

#[test]
fn derive_keeps_the_first_source_for_a_host() {
    let pins = Pins::derive(&PinInputs {
        submodules: Vec::new(),
        remotes: vec!["https://code.example.test/example-org/app.git".into()],
        user_registries: vec!["https://registry.example.test/npm/".into()],
        project_registries: vec![
            "https://docs.example.test/npm/".into(),
            "https://project.example.test/npm/".into(),
        ],
        provider_hosts: vec!["api.provider.example".into()],
        catalog_hosts: vec!["code.example.test".into(), "docs.example.test".into()],
        development_ports: vec![5173],
    });
    assert_eq!(
        pins.source(&name("project.example.test")),
        Some(PinSource::ProjectRegistry)
    );
    assert_eq!(
        pins.source(&name("code.example.test")),
        Some(PinSource::RepositoryRemote)
    );
    assert_eq!(
        pins.source(&name("registry.example.test")),
        Some(PinSource::UserRegistry)
    );
    assert_eq!(
        pins.source(&name("api.provider.example")),
        Some(PinSource::HarnessProvider)
    );
    assert_eq!(
        pins.source(&name("docs.example.test")),
        Some(PinSource::ReadCatalog)
    );
    assert_eq!(pins.service(5173), Some(PinSource::DevelopmentService));
    assert_eq!(pins.service(5174), None);
    assert_eq!(pins.len(), 6);
    // A host keeps its first source, but a registry setting that names it
    // is still remembered.
    assert!(pins.registry(&name("docs.example.test")));
    assert!(pins.registry(&name("registry.example.test")));
    assert!(!pins.registry(&name("code.example.test")));
}

#[test]
fn local_and_address_hosts_are_never_pinned_by_name() {
    let pins = Pins::derive(&PinInputs {
        remotes: vec![
            "http://localhost:3000/app.git".into(),
            "https://127.0.0.1/app.git".into(),
            "https://198.51.100.7/app.git".into(),
        ],
        catalog_hosts: vec!["app.localhost".into()],
        ..PinInputs::default()
    });
    assert!(pins.is_empty());
}

#[test]
fn registries_need_a_network_scheme() {
    let pins = Pins::derive(&PinInputs {
        user_registries: vec![
            "file:///srv/npm".into(),
            "not a url".into(),
            "javascript:alert(1)".into(),
        ],
        ..PinInputs::default()
    });
    assert!(pins.is_empty());
}

#[test]
fn the_pin_count_is_bounded() {
    let catalog_hosts = (0..MAX_PINS + 10)
        .map(|index| format!("h{index}.example.test"))
        .collect();
    let pins = Pins::derive(&PinInputs {
        catalog_hosts,
        ..PinInputs::default()
    });
    assert_eq!(pins.len(), MAX_PINS);
}
