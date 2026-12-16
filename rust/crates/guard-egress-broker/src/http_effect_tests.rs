use super::*;

fn route(
    host: &str,
    method: &str,
    path: &str,
    class: ActionClassV2,
    reversible: bool,
) -> PackRoute {
    PackRoute {
        host: host.to_owned(),
        method: method.to_owned(),
        path: path.to_owned(),
        class,
        reversible,
        production: false,
    }
}

fn catalog() -> PackCatalog {
    PackCatalog::new(&[
        route(
            "api.example-code.test",
            "GET",
            "/repos/{repository*}/items",
            ActionClassV2::Read,
            false,
        ),
        route(
            "api.example-code.test",
            "POST",
            "/repos/{repository*}/items/{number}/notes",
            ActionClassV2::Send,
            true,
        ),
        route(
            "api.example-code.test",
            "PUT",
            "/repos/{repository*}/changes/{number}/land",
            ActionClassV2::Execute,
            false,
        ),
        route(
            "api.example-code.test",
            "GET",
            "/repos/{repository*}/export",
            ActionClassV2::Export,
            false,
        ),
        route(
            "{tenant}.api.example-mail.test",
            "POST",
            "/v1/lists/{id}",
            ActionClassV2::Update,
            true,
        ),
        route(
            "docs.example-cloud.test",
            "POST",
            "/v1/documents/{id}:batchUpdate",
            ActionClassV2::Update,
            true,
        ),
        PackRoute {
            production: true,
            ..route(
                "deploy.example-cloud.test",
                "POST",
                "/v1/apps/{id}",
                ActionClassV2::Update,
                true,
            )
        },
    ])
}

fn request<'a>(
    family: CredentialFamilyV1,
    usage: Use,
    host: &'a str,
    method: &'a str,
    target: &'a str,
    body: &'a [u8],
) -> CredentialRequest<'a> {
    CredentialRequest {
        family,
        usage,
        host,
        method,
        target,
        body,
        credential: true,
    }
}

#[test]
fn unknown_is_held_on_a_pinned_credential_host_denied_elsewhere_and_never_contained() {
    assert_eq!(unknown_tier(Crossing::Contained), None);
    assert_eq!(
        unknown_tier(Crossing::Pinned { credential: true }),
        Some(EffectTier::HeldCrossing)
    );
    assert_eq!(
        unknown_tier(Crossing::Pinned { credential: false }),
        Some(EffectTier::Denied)
    );
    assert_eq!(unknown_tier(Crossing::Unpinned), Some(EffectTier::Denied));
}

#[test]
fn a_git_host_request_no_family_rule_names_is_unknown_and_held() {
    let packs = PackCatalog::empty();
    let git = CredentialFamilyV1::GitHttps;
    let post = request(
        git,
        Use::Pass,
        "code.example.test",
        "POST",
        "/session",
        b"a=b",
    );
    let classified = credential(&packs, &post);
    assert_eq!(classified.id, UNKNOWN);
    assert_eq!(classified.tier, EffectTier::HeldCrossing);
    assert!(!classified.passes());

    let page = request(git, Use::Pass, "code.example.test", "GET", "/org/repo", b"");
    assert_eq!(credential(&packs, &page).id, WEB_READ_PINNED);
    assert!(credential(&packs, &page).passes());

    let fetch = request(
        git,
        Use::Lend,
        "code.example.test",
        "POST",
        "/o/r.git/git-upload-pack",
        b"",
    );
    assert_eq!(credential(&packs, &fetch).id, "git.fetch.pinned");
    assert!(credential(&packs, &fetch).passes());

    let push = request(
        git,
        Use::Held,
        "code.example.test",
        "POST",
        "/o/r.git/git-receive-pack",
        b"",
    );
    assert_eq!(credential(&packs, &push).tier, EffectTier::HeldCrossing);
}

#[test]
fn an_lfs_batch_passes_only_when_it_only_downloads() {
    let packs = PackCatalog::empty();
    let git = CredentialFamilyV1::GitHttps;
    let target = "/o/r.git/info/lfs/objects/batch";
    let download = br#"{"operation":"download","objects":[]}"#;
    let upload = br#"{"operation":"upload","objects":[]}"#;
    let fetch = request(
        git,
        Use::Pass,
        "code.example.test",
        "POST",
        target,
        download,
    );
    assert_eq!(credential(&packs, &fetch).id, "git.fetch.pinned");
    let send = request(git, Use::Pass, "code.example.test", "POST", target, upload);
    assert_eq!(credential(&packs, &send).id, UNKNOWN);
    let garbled = request(git, Use::Pass, "code.example.test", "POST", target, b"{");
    assert_eq!(credential(&packs, &garbled).id, UNKNOWN);
}

#[test]
fn registry_and_code_host_requests_take_their_family_class() {
    let packs = PackCatalog::empty();
    let registry = CredentialFamilyV1::PackageRegistry;
    let api = CredentialFamilyV1::CodeHostApi;
    let host = "registry.example.test";
    let cases = [
        (
            request(registry, Use::Lend, host, "GET", "/pkg", b""),
            "package.install.fetch",
        ),
        (
            request(
                registry,
                Use::Pass,
                host,
                "POST",
                "/-/npm/v1/security/audits",
                b"{}",
            ),
            "package.install.audit",
        ),
        (
            request(registry, Use::Pass, host, "GET", "/-/ping", b""),
            WEB_READ_PINNED,
        ),
        (
            request(registry, Use::Held, host, "PUT", "/pkg", b"{}"),
            "package.publish.registry",
        ),
        (
            request(registry, Use::Held, host, "DELETE", "/pkg/-rev/1", b""),
            UNKNOWN,
        ),
        (
            request(api, Use::Lend, host, "GET", "/repos/o/r", b""),
            "code-host.api.read",
        ),
        (
            request(
                CredentialFamilyV1::CloudCli,
                Use::Lend,
                host,
                "POST",
                "/",
                b"Action=DescribeInstances",
            ),
            "cloud.api.read",
        ),
        (
            request(
                CredentialFamilyV1::ClusterApi,
                Use::Lend,
                host,
                "GET",
                "/api/v1/nodes",
                b"",
            ),
            "cluster.api.read",
        ),
        (
            request(
                CredentialFamilyV1::ClusterApi,
                Use::Held,
                host,
                "DELETE",
                "/api/v1/namespaces/default/pods/one",
                b"",
            ),
            UNKNOWN,
        ),
        (
            request(
                CredentialFamilyV1::CloudCli,
                Use::Held,
                host,
                "POST",
                "/",
                b"",
            ),
            UNKNOWN,
        ),
        (
            request(api, Use::Lend, host, "POST", "/repos/o/r/issues", b"{}"),
            "code-host.api.write",
        ),
        (
            request(api, Use::Held, host, "DELETE", "/repos/o/r", b""),
            "code-host.api.held",
        ),
        (
            request(api, Use::Pass, host, "GET", "/repos/x/y", b""),
            WEB_READ_PINNED,
        ),
        (
            request(api, Use::Pass, host, "POST", "/graphql", b"{}"),
            UNKNOWN,
        ),
    ];
    for (request, expected) in cases {
        assert_eq!(credential(&packs, &request).id, expected, "{request:?}");
    }
}

#[test]
fn a_pack_holds_what_the_family_would_lend_but_never_lends_what_it_holds() {
    let packs = catalog();
    let api = CredentialFamilyV1::CodeHostApi;
    let host = "api.example-code.test";
    let land = request(
        api,
        Use::Lend,
        host,
        "PUT",
        "/repos/o/r/changes/7/land",
        b"{}",
    );
    let classified = credential(&packs, &land);
    assert_eq!(classified.id, "cloud.execute.held");
    assert_eq!(classified.tier, EffectTier::HeldCrossing);

    // A read the pack names does not loosen a family hold.
    let held_read = request(api, Use::Held, host, "GET", "/repos/o/r/items", b"");
    assert_eq!(credential(&packs, &held_read).id, "code-host.api.held");

    // A routine pack class on a routine family class keeps the family's name.
    let note = request(
        api,
        Use::Lend,
        host,
        "POST",
        "/repos/o/r/items/3/notes",
        b"{}",
    );
    let classified = credential(&packs, &note);
    assert_eq!(classified.id, "code-host.api.write");
    assert!(classified.passes());

    // An export is held even when the family would lend the read.
    let export = request(api, Use::Lend, host, "GET", "/repos/o/r/export", b"");
    assert_eq!(credential(&packs, &export).id, "cloud.export.held");
}

#[test]
fn a_reversible_pack_write_is_routine_only_on_a_lent_non_production_target() {
    let packs = catalog();
    assert_eq!(
        packs.class(
            "api.example-code.test",
            "POST",
            "/repos/o/r/items/3/notes",
            true
        ),
        Some("cloud.write.reversible")
    );
    assert_eq!(
        packs.class(
            "api.example-code.test",
            "POST",
            "/repos/o/r/items/3/notes",
            false
        ),
        Some("message.send.held")
    );
    assert_eq!(
        packs.class("deploy.example-cloud.test", "POST", "/v1/apps/a1", true),
        Some("cloud.update.held")
    );
}

#[test]
fn a_web_read_a_pack_calls_anything_but_a_read_is_denied() {
    let packs = catalog();
    let read = web_read(
        &packs,
        "api.example-code.test",
        "GET",
        "/repos/o/r/items?state=open",
    );
    assert_eq!(read.id, WEB_READ_BOUNDED);
    assert!(read.passes());
    let export = web_read(&packs, "api.example-code.test", "GET", "/repos/o/r/export");
    assert_eq!(export.id, "cloud.export.held");
    assert_eq!(export.tier, EffectTier::Denied);
    let unmatched = web_read(&packs, "api.example-code.test", "GET", "/elsewhere");
    assert_eq!(unmatched.id, WEB_READ_BOUNDED);
    assert!(unmatched.passes());
}

#[test]
fn templates_match_spans_labels_affixes_and_encoded_literals() {
    let packs = catalog();
    let land = |target: &str| packs.class("api.example-code.test", "PUT", target, true);
    assert_eq!(
        land("/repos/o/r/changes/7/land"),
        Some("cloud.execute.held")
    );
    assert_eq!(
        land("/repos/group/sub/r/changes/7/land"),
        Some("cloud.execute.held")
    );
    assert_eq!(
        land("/REPOS/o/r/changes/7/Land"),
        Some("cloud.execute.held")
    );
    assert_eq!(
        land("/repos/o/r/changes/7/l%61nd"),
        Some("cloud.execute.held")
    );
    assert_eq!(
        land("/repos/o/r/changes/7/land?x=1"),
        Some("cloud.execute.held")
    );
    assert_eq!(land("/repos/changes/7/land"), None);
    assert_eq!(land("/repos/o/r/changes//land"), None);
    assert_eq!(land("/repos/o/r/changes/7/land/more"), None);
    assert_eq!(
        packs.class("api.example-code.test", "HEAD", "/repos/o/r/export", true),
        Some("cloud.export.held")
    );

    let lists = |host: &str| packs.class(host, "POST", "/v1/lists/9", false);
    assert_eq!(
        lists("us1.api.example-mail.test"),
        Some("cloud.update.held")
    );
    assert_eq!(lists("api.example-mail.test"), None);
    assert_eq!(lists("a.b.api.example-mail.test"), None);
    assert_eq!(lists("us1.api.example-mail.test.evil.test"), None);

    let batch = |target: &str| packs.class("docs.example-cloud.test", "POST", target, false);
    assert_eq!(
        batch("/v1/documents/d1:batchUpdate"),
        Some("cloud.update.held")
    );
    assert_eq!(batch("/v1/documents/:batchUpdate"), None);
    assert_eq!(batch("/v1/documents/d1"), None);
}

#[test]
fn unreadable_templates_are_skipped() {
    let packs = PackCatalog::new(&[
        route(
            "{a}{b}.example.test",
            "GET",
            "/x",
            ActionClassV2::Read,
            false,
        ),
        route(
            "api.example.test",
            "GET",
            "no-slash",
            ActionClassV2::Read,
            false,
        ),
        route(
            "api.example.test",
            "GET",
            "/x/{a}{b}",
            ActionClassV2::Read,
            false,
        ),
        route(
            "api.example.test",
            "GET",
            "/x/pre{a*}",
            ActionClassV2::Read,
            false,
        ),
        route(
            "api.example.test",
            "GET",
            "/x/{}",
            ActionClassV2::Read,
            false,
        ),
    ]);
    assert!(packs.is_empty());
}

#[test]
fn every_class_this_module_names_is_in_the_registry() {
    let registry = EffectRegistry::built_in();
    let classes = [
        ActionClassV2::Read,
        ActionClassV2::Draft,
        ActionClassV2::Send,
        ActionClassV2::Share,
        ActionClassV2::Export,
        ActionClassV2::Update,
        ActionClassV2::Delete,
        ActionClassV2::Execute,
        ActionClassV2::Pay,
        ActionClassV2::Admin,
    ];
    let mut ids = vec![UNKNOWN, WEB_READ_BOUNDED, WEB_READ_PINNED];
    for class in classes {
        for (reversible, production) in [(false, false), (true, false), (true, true)] {
            let route = PackRoute {
                production,
                ..route("h.example.test", "GET", "/", class, reversible)
            };
            let (held, lent) = pack_ids(&route);
            ids.extend([held, lent]);
        }
    }
    let families = [
        CredentialFamilyV1::GitHttps,
        CredentialFamilyV1::CodeHostApi,
        CredentialFamilyV1::PackageRegistry,
    ];
    for family in families {
        for usage in [Use::Lend, Use::Held, Use::Pass] {
            for method in ["GET", "POST", "PUT"] {
                ids.push(built_in_class(&request(
                    family, usage, "h", method, "/", b"",
                )));
            }
        }
    }
    for id in ids {
        assert!(registry.get(id).is_some(), "{id} is not a registry class");
    }
    // Only reads are routine without a lent, pinned target.
    for class in classes {
        let (held, _) = pack_ids(&route("h.example.test", "GET", "/", class, true));
        assert_eq!(
            registry.tier(held) <= EffectTier::RoutineCrossing,
            class == ActionClassV2::Read,
            "{class:?}"
        );
    }
}

#[test]
fn an_unknown_request_to_a_remote_with_nothing_lent_is_denied() {
    let packs = PackCatalog::empty();
    let git = CredentialFamilyV1::GitHttps;
    let target = "/o/r.git/info/lfs/objects/batch";
    let mut send = request(git, Use::Pass, "code.example.test", "POST", target, b"{");
    assert_eq!(credential(&packs, &send).tier, EffectTier::HeldCrossing);
    send.credential = false;
    let classified = credential(&packs, &send);
    assert_eq!(classified.id, UNKNOWN);
    assert_eq!(classified.tier, EffectTier::Denied);
}

#[path = "http_effect_policy_tests.rs"]
mod policy;
