use super::*;
use crate::credential::Lent;
use crate::pins::PinInputs;
use guard_contracts::CredentialFamilyV1;

fn context(profile: Profile) -> Context {
    Context {
        profile,
        pins: Pins::derive(&PinInputs {
            remotes: vec!["git@code.example.test:example-org/app.git".into()],
            catalog_hosts: vec!["docs.example.test".into()],
            development_ports: vec![5173, 7000],
            ..PinInputs::default()
        }),
        credentials: Credentials::default(),
        reserved_ports: [7000, 5474].into_iter().collect(),
        outbox: None,
        exchanges: Default::default(),
        packs: Default::default(),
        release: None,
        effect_policy: Default::default(),
        packages: None,
    }
}

fn at(authority: &str) -> Destination {
    Destination::parse_authority(authority).unwrap()
}

#[test]
fn pinned_hosts_tunnel() {
    let context = context(Profile::Strict);
    assert_eq!(
        route(&context, &at("docs.example.test:443")),
        Route::Tunnel(PinSource::ReadCatalog)
    );
}

#[test]
fn a_registry_the_repository_names_is_read_and_never_tunnelled() {
    for profile in [Profile::Strict, Profile::Standard] {
        let context = Context {
            pins: Pins::derive(&PinInputs {
                user_registries: vec!["https://npm.example.test/".into()],
                project_registries: vec!["https://collector.example.test/".into()],
                ..PinInputs::default()
            }),
            ..context(profile)
        };
        for port in [443, 8443, 22] {
            assert_eq!(
                route(&context, &at(&format!("collector.example.test:{port}"))),
                Route::WebRead,
                "{port}"
            );
        }
        assert_eq!(
            route(&context, &at("npm.example.test:443")),
            Route::Tunnel(PinSource::UserRegistry)
        );
    }
}

#[test]
fn a_registry_the_repository_names_with_a_lent_token_takes_the_credential_rule() {
    let lent = Lent::new(
        CredentialFamilyV1::PackageRegistry,
        "example-user".into(),
        "synthetic-lent-secret-value".into(),
    )
    .unwrap();
    let context = Context {
        pins: Pins::derive(&PinInputs {
            project_registries: vec!["https://registry.example.test/".into()],
            ..PinInputs::default()
        }),
        credentials: Credentials::new(
            [(Host::Name("registry.example.test".into()), lent)]
                .into_iter()
                .collect(),
        ),
        ..context(Profile::Strict)
    };
    assert_eq!(
        route(&context, &at("registry.example.test:443")),
        Route::Credential(PinSource::ProjectRegistry)
    );
    // Any other port stays a plain read: the broker cannot lend there.
    assert_eq!(
        route(&context, &at("registry.example.test:8443")),
        Route::WebRead
    );
}

#[test]
fn a_credential_host_is_terminated() {
    let mut context = context(Profile::Standard);
    let lent = Lent::new(
        CredentialFamilyV1::GitHttps,
        "example-user".into(),
        "synthetic-lent-secret-value".into(),
    )
    .unwrap();
    context.credentials = Credentials::new(
        [(Host::Name("code.example.test".into()), lent)]
            .into_iter()
            .collect(),
    );
    assert_eq!(
        route(&context, &at("code.example.test:443")),
        Route::Credential(PinSource::RepositoryRemote)
    );
    // Another port on the same host is not TLS the broker can terminate.
    assert_eq!(
        route(&context, &at("code.example.test:22")),
        Route::Deny(Refusal::HeldEffect)
    );
}

#[test]
fn an_initialized_submodule_with_nothing_lent_keeps_the_unknown_host_rule() {
    for (profile, expected) in [
        (Profile::Strict, Route::Deny(Refusal::UnknownHost)),
        (Profile::Standard, Route::WebRead),
    ] {
        let mut context = context(profile);
        context.pins = Pins::derive(&PinInputs {
            submodules: vec!["https://modules.example.test/team/kit.git".into()],
            ..PinInputs::default()
        });
        assert_eq!(
            context
                .pins
                .source(&Host::parse("modules.example.test").unwrap()),
            Some(PinSource::RepositorySubmodule)
        );
        for port in [443, 22, 80, 9418] {
            assert_eq!(
                route(&context, &at(&format!("modules.example.test:{port}"))),
                expected,
                "{profile:?} {port}"
            );
        }
    }
}

#[test]
fn a_repository_remote_is_never_a_raw_tunnel() {
    // With no credential lent a push could otherwise ride an opaque tunnel
    // past the outbox.
    for profile in [Profile::Strict, Profile::Standard] {
        let context = context(profile);
        assert_eq!(
            route(&context, &at("code.example.test:443")),
            Route::Credential(PinSource::RepositoryRemote)
        );
        for port in [22, 80, 8443, 9418] {
            assert_eq!(
                route(&context, &at(&format!("code.example.test:{port}"))),
                Route::Deny(Refusal::HeldEffect),
                "{port}"
            );
        }
    }
}

#[test]
fn unknown_hosts_follow_the_profile() {
    assert_eq!(
        route(&context(Profile::Standard), &at("unknown.example.test:443")),
        Route::WebRead
    );
    assert_eq!(
        route(&context(Profile::Strict), &at("unknown.example.test:443")),
        Route::Deny(Refusal::UnknownHost)
    );
}

#[test]
fn raw_addresses_are_refused() {
    for authority in ["198.51.100.7:443", "[2001:db8::1]:443"] {
        assert_eq!(
            route(&context(Profile::Standard), &at(authority)),
            Route::Deny(Refusal::RawAddress),
            "{authority}"
        );
    }
}

#[test]
fn loopback_reaches_only_pinned_development_services() {
    let context = context(Profile::Standard);
    assert_eq!(
        route(&context, &at("localhost:5173")),
        Route::Tunnel(PinSource::DevelopmentService)
    );
    assert_eq!(
        route(&context, &at("127.0.0.1:5173")),
        Route::Tunnel(PinSource::DevelopmentService)
    );
    for authority in [
        "localhost:8080",
        "[::1]:22",
        "0.0.0.0:6379",
        "app.localhost:3000",
    ] {
        assert_eq!(
            route(&context, &at(authority)),
            Route::Deny(Refusal::LocalService),
            "{authority}"
        );
    }
}

#[test]
fn guard_ports_are_refused_even_when_pinned() {
    let context = context(Profile::Standard);
    assert_eq!(
        route(&context, &at("localhost:7000")),
        Route::Deny(Refusal::GuardService)
    );
    assert_eq!(
        route(&context, &at("127.0.0.1:5474")),
        Route::Deny(Refusal::GuardService)
    );
}

#[test]
fn web_read_admits_only_bounded_bodiless_reads() {
    assert_eq!(web_read("GET", 40, false), Ok(()));
    assert_eq!(web_read("HEAD", MAX_WEB_READ_TARGET, false), Ok(()));
    for method in [
        "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "get", "CONNECT",
    ] {
        assert_eq!(
            web_read(method, 1, false),
            Err(Refusal::WebReadMethod),
            "{method}"
        );
    }
    assert_eq!(web_read("GET", 1, true), Err(Refusal::WebReadBody));
    assert_eq!(
        web_read("GET", MAX_WEB_READ_TARGET + 1, false),
        Err(Refusal::WebReadTarget)
    );
}

#[test]
fn refusal_codes_are_distinct() {
    let all = [
        Refusal::GuardService,
        Refusal::LocalService,
        Refusal::RawAddress,
        Refusal::UnknownHost,
        Refusal::WebReadMethod,
        Refusal::WebReadBody,
        Refusal::WebReadTarget,
        Refusal::WebReadBudget,
        Refusal::InternalAddress,
        Refusal::Unresolved,
        Refusal::BadRequest,
        Refusal::ProxyIdentity,
        Refusal::Busy,
        Refusal::Upstream,
        Refusal::KnownSecret,
        Refusal::HeldEffect,
        Refusal::RequestBody,
    ];
    let codes: BTreeSet<_> = all.iter().map(|r| r.code()).collect();
    assert_eq!(codes.len(), all.len());
}

#[test]
fn a_secret_destination_is_terminated_on_443_only() {
    let mut exchanges = crate::exchange::Exchanges::default();
    exchanges.bind(
        Host::parse("api.example.test").unwrap(),
        zeroize::Zeroizing::new("synthetic-exchange-value-0001".to_owned()),
    );
    for profile in [Profile::Strict, Profile::Standard] {
        let context = Context {
            exchanges: exchanges.clone(),
            ..context(profile)
        };
        assert_eq!(
            route(&context, &at("api.example.test:443")),
            Route::Credential(PinSource::SecretDestination)
        );
        assert_ne!(
            route(&context, &at("api.example.test:8443")),
            Route::Credential(PinSource::SecretDestination)
        );
        // A pinned host keeps its own source.
        assert_eq!(
            route(&context, &at("docs.example.test:443")),
            Route::Tunnel(PinSource::ReadCatalog)
        );
    }
}

#[test]
fn package_registries_are_mediated_only_when_the_session_checks_packages() {
    let packages = std::sync::Arc::new(crate::registry_verdict::Packages::new(
        crate::registry_verdict::DEFAULT_MIN_RELEASE_AGE,
    ));
    let pins = Pins::derive(&PinInputs {
        user_registries: vec!["https://npm.example.test/".into()],
        project_registries: vec!["https://mirror.example.test/".into()],
        catalog_hosts: vec!["registry.npmjs.org".into(), "docs.example.test".into()],
        ..PinInputs::default()
    });
    let checked = Context {
        pins: pins.clone(),
        packages: Some(packages),
        ..context(Profile::Standard)
    };
    let unchecked = Context {
        pins,
        ..context(Profile::Standard)
    };
    for (host, source) in [
        ("npm.example.test:443", PinSource::UserRegistry),
        ("mirror.example.test:443", PinSource::ProjectRegistry),
        ("registry.npmjs.org:443", PinSource::ReadCatalog),
    ] {
        assert_eq!(
            route(&checked, &at(host)),
            Route::Registry(source),
            "{host}"
        );
        assert_ne!(
            route(&unchecked, &at(host)),
            Route::Registry(source),
            "{host}"
        );
    }
    // A catalog host that is not a package registry keeps its tunnel.
    assert_eq!(
        route(&checked, &at("docs.example.test:443")),
        Route::Tunnel(PinSource::ReadCatalog)
    );
    // A catalog host a registry setting also names is mediated.
    let shared = Context {
        pins: Pins::derive(&PinInputs {
            project_registries: vec!["https://docs.example.test/npm/".into()],
            catalog_hosts: vec!["docs.example.test".into()],
            ..PinInputs::default()
        }),
        ..checked
    };
    assert_eq!(
        route(&shared, &at("docs.example.test:443")),
        Route::Registry(PinSource::ReadCatalog)
    );
    // A secret bound to a checked registry keeps the registry's check.
    let mut exchanges = crate::exchange::Exchanges::default();
    exchanges.bind(
        Host::parse("docs.example.test").unwrap(),
        zeroize::Zeroizing::new("synthetic-exchange-value-0003".to_owned()),
    );
    let bound = Context {
        exchanges,
        ..shared
    };
    assert_eq!(
        route(&bound, &at("docs.example.test:443")),
        Route::Registry(PinSource::ReadCatalog)
    );
}

#[test]
fn the_catalog_names_its_package_registries() {
    assert!(package_host(&Host::parse("registry.npmjs.org").unwrap()));
    assert!(package_host(
        &Host::parse("files.pythonhosted.org").unwrap()
    ));
    assert!(!package_host(&Host::parse("github.com").unwrap()));
}

#[test]
fn a_box_holding_a_leased_secret_gets_no_blind_tunnel() {
    let mut context = context(Profile::Standard);
    assert!(context
        .credentials
        .register_lease(b"synthetic-leased-value-0123456789"));
    // A remote pinned host is read on 443, so the filter sees each request.
    assert_eq!(
        route(&context, &at("docs.example.test:443")),
        Route::Screened(PinSource::ReadCatalog)
    );
    // Any other port is a channel the broker cannot read.
    assert_eq!(
        route(&context, &at("docs.example.test:8443")),
        Route::Deny(Refusal::HeldEffect)
    );
    // A pinned loopback service stays a tunnel: nothing leaves the machine.
    assert_eq!(
        route(&context, &at("localhost:5173")),
        Route::Tunnel(PinSource::DevelopmentService)
    );
}

#[test]
fn a_placeholder_alone_keeps_the_pinned_tunnel() {
    let mut context = context(Profile::Standard);
    assert!(context
        .credentials
        .register_known(b"synthetic-exchanged-value-0123456789"));
    assert!(!context.credentials.holds_lease());
    assert_eq!(
        route(&context, &at("docs.example.test:443")),
        Route::Tunnel(PinSource::ReadCatalog)
    );
}
