use std::io::Write;

use super::*;

const REGISTRY: &str = "registry.example.test";

fn widget(version: &str) -> Artifact {
    Artifact {
        ecosystem: Ecosystem::Npm,
        name: "widget".to_owned(),
        version: version.to_owned(),
    }
}

/// One ustar entry: a header and its content padded to whole blocks.
fn entry(name: &str, kind: u8, content: &[u8]) -> Vec<u8> {
    let mut header = [0u8; BLOCK];
    header[..name.len()].copy_from_slice(name.as_bytes());
    let size = format!("{:011o}\0", content.len());
    header[124..136].copy_from_slice(size.as_bytes());
    header[156] = kind;
    header[257..263].copy_from_slice(b"ustar\0");
    let mut out = header.to_vec();
    out.extend_from_slice(content);
    out.resize(out.len().div_ceil(BLOCK) * BLOCK, 0);
    out
}

fn tgz(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut tar: Vec<u8> = entries.concat();
    tar.extend_from_slice(&[0u8; BLOCK * 2]);
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&tar).expect("write");
    encoder.finish().expect("finish")
}

fn package(scripts: &str) -> Vec<u8> {
    tgz(&[
        entry("package/README.md", b'0', b"# widget\n"),
        entry(
            "package/package.json",
            b'0',
            format!(r#"{{"name":"widget","version":"1.0.0"{scripts}}}"#).as_bytes(),
        ),
    ])
}

#[test]
fn an_install_hook_in_the_tarball_is_shown() {
    let hooked = package(r#","scripts":{"postinstall":"node setup.js","test":"node --test"}"#);
    assert_eq!(npm_scripts(&hooked), Scripts::Runs);
    let plain = package(r#","scripts":{"test":"node --test"}"#);
    assert_eq!(npm_scripts(&plain), Scripts::None);
    assert_eq!(npm_scripts(&package("")), Scripts::None);
}

#[test]
fn a_tarball_the_broker_cannot_read_says_so() {
    assert_eq!(npm_scripts(b"not a tarball"), Scripts::Unread);
    let renamed = tgz(&[
        entry("PaxHeader", b'x', b"20 path=other.json\n"),
        entry(
            "package/package.json",
            b'0',
            br#"{"scripts":{"install":"x"}}"#,
        ),
    ]);
    assert_eq!(npm_scripts(&renamed), Scripts::Unread);
    let nested = tgz(&[entry(
        "package/lib/package.json",
        b'0',
        br#"{"scripts":{"install":"x"}}"#,
    )]);
    assert_eq!(npm_scripts(&nested), Scripts::Unread);
    let broken = tgz(&[entry("package/package.json", b'0', b"{")]);
    assert_eq!(npm_scripts(&broken), Scripts::Unread);
}

#[test]
fn a_python_source_archive_runs_setup_code_and_a_wheel_does_not() {
    let artifact = Artifact {
        ecosystem: Ecosystem::PyPi,
        name: "widget".to_owned(),
        version: "1.0.0".to_owned(),
    };
    let wheel = "/packages/widget-1.0.0-py3-none-any.whl";
    assert_eq!(scripts(&artifact, wheel, b""), Scripts::None);
    let source = "/packages/widget-1.0.0.tar.gz";
    assert_eq!(scripts(&artifact, source, b""), Scripts::Runs);
}

#[test]
fn an_answer_covers_one_artifact_on_one_registry() {
    let first = binding(REGISTRY, &widget("1.0.0"), "sha512-a").expect("binding");
    assert_eq!(first.class.as_str(), CLASS);
    assert_eq!(
        first,
        binding(REGISTRY, &widget("1.0.0"), "sha512-a").unwrap()
    );
    for other in [
        binding(REGISTRY, &widget("1.0.0"), "sha512-b"),
        binding(REGISTRY, &widget("1.0.1"), "sha512-a"),
        binding("mirror.example.test", &widget("1.0.0"), "sha512-a"),
    ] {
        let other = other.expect("binding");
        assert_ne!(other.key, first.key);
        assert_ne!(other.digest, first.digest);
    }
}

#[test]
fn the_preview_names_the_package_the_reason_and_the_install_code() {
    let body = package(r#","scripts":{"preinstall":"x"}"#);
    let served = Served {
        registry: REGISTRY,
        artifact: &widget("1.0.0"),
        integrity: "sha512-a",
        target: "/widget/-/widget-1.0.0.tgz",
        body: &body,
    };
    let effect = held("session", &served, HoldReason::Young, Some(5 * 60 * 60)).expect("effect");
    assert_eq!(effect.kind, EffectReviewKindV1::Held);
    assert_eq!(effect.preview.destination, REGISTRY);
    assert_eq!(
        effect.preview.items,
        [
            "npm widget 1.0.0",
            "Held: this version was published less than 72 hours ago",
            "Published 5 hours ago",
            "Runs its own install scripts",
            "Names no author Guard can show",
        ]
    );
}

#[test]
fn the_preview_says_when_the_age_is_unknown() {
    let shown = preview(
        REGISTRY,
        &widget("1.0.0"),
        HoldReason::Unknown,
        None,
        Scripts::Unread,
        None,
    );
    assert_eq!(shown.items[2], "Publish date unknown");
    let old = preview(
        REGISTRY,
        &widget("1.0.0"),
        HoldReason::Different,
        Some(10 * 24 * 60 * 60),
        Scripts::None,
        None,
    );
    assert_eq!(old.items[2], "Published 10 days ago");
}

#[test]
fn a_second_manifest_or_a_native_build_is_never_shown_as_script_free() {
    let decoy = tgz(&[
        entry("package/package.json", b'0', br#"{"name":"widget"}"#),
        entry(
            "package/package.json",
            b'0',
            br#"{"name":"widget","scripts":{"postinstall":"node x.js"}}"#,
        ),
    ]);
    assert_eq!(npm_scripts(&decoy), Scripts::Unread);
    let native = tgz(&[
        entry("package/package.json", b'0', br#"{"name":"widget"}"#),
        entry("package/binding.gyp", b'0', b"{}"),
    ]);
    assert_eq!(npm_scripts(&native), Scripts::Runs);
    let nested_gyp = tgz(&[
        entry("package/package.json", b'0', br#"{"name":"widget"}"#),
        entry("package/deps/binding.gyp", b'0', b"{}"),
    ]);
    assert_eq!(npm_scripts(&nested_gyp), Scripts::None);
}

#[test]
fn a_dot_component_still_names_the_root_manifest() {
    let aliased = tgz(&[
        entry("package/package.json", b'0', br#"{"name":"widget"}"#),
        entry(
            "package/./package.json",
            b'0',
            br#"{"name":"widget","scripts":{"postinstall":"node x.js"}}"#,
        ),
    ]);
    assert_eq!(npm_scripts(&aliased), Scripts::Unread);
}

#[test]
fn a_scoped_policy_rule_names_the_binding_target() {
    let integrity = "sha512-synthetic";
    let target = target_digest("registry.example.test", &widget("1.0.0"), integrity).unwrap();
    let bound = binding("registry.example.test", &widget("1.0.0"), integrity).unwrap();
    let class = EffectClassId::try_from(CLASS.to_owned()).unwrap();
    assert_eq!(
        bound.key,
        compute_effect_key(&class, &target, None, &[]).unwrap()
    );
}

#[test]
fn the_first_component_is_dropped_as_it_stands() {
    let built = tgz(&[
        entry("package/package.json", b'0', br#"{"name":"widget"}"#),
        entry("./binding.gyp", b'0', b"{}"),
    ]);
    assert_eq!(npm_scripts(&built), Scripts::Runs);
    let twice = tgz(&[
        entry("package/package.json", b'0', br#"{"name":"widget"}"#),
        entry("./package.json", b'0', br#"{"scripts":{"install":"x"}}"#),
    ]);
    assert_eq!(npm_scripts(&twice), Scripts::Unread);
}

#[test]
fn an_entry_past_the_end_of_the_archive_is_never_shown_as_script_free() {
    let plain = entry("package/package.json", b'0', br#"{"name":"widget"}"#);
    let hooked = entry(
        "package/package.json",
        b'0',
        br#"{"scripts":{"postinstall":"x"}}"#,
    );
    let mut tar = plain.clone();
    tar.extend_from_slice(&[0u8; BLOCK * 2]);
    tar.extend_from_slice(&hooked);
    tar.extend_from_slice(&[0u8; BLOCK * 2]);
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&tar).expect("write");
    assert_eq!(
        npm_scripts(&encoder.finish().expect("finish")),
        Scripts::Unread
    );

    // The hooked manifest in a second gzip member.
    let mut members = tgz(&[plain]);
    members.extend(tgz(&[hooked]));
    assert_ne!(npm_scripts(&members), Scripts::None);
}

#[test]
fn the_preview_shows_the_author_the_package_claims_and_says_so() {
    let named = package(r#","author":"Example Maker <maker@example.test> (https://example.test)""#);
    assert_eq!(
        npm_contents(&named).author.as_deref(),
        Some("Example Maker")
    );
    let object = package(r#","author":{"name":"Example Maker","email":"maker@example.test"}"#);
    assert_eq!(
        npm_contents(&object).author.as_deref(),
        Some("Example Maker")
    );
    let served = Served {
        registry: REGISTRY,
        artifact: &widget("1.0.0"),
        integrity: "sha512-a",
        target: "/widget/-/widget-1.0.0.tgz",
        body: &named,
    };
    let effect = held("session", &served, HoldReason::Unknown, None).expect("effect");
    assert_eq!(
        effect.preview.items[4],
        "Names its author as Example Maker (not confirmed by the registry)"
    );
}

#[test]
fn an_author_with_hidden_text_or_a_link_is_never_shown() {
    for mark in [
        '\u{202e}', '\u{2066}', '\u{200b}', '\u{feff}', '\u{00ad}', '\u{2028}', '\u{3164}', '\n',
    ] {
        let manifest = serde_json::json!({ "author": format!("Example{mark} Maker") });
        assert_eq!(claimed_author(&manifest), None, "{mark:?}");
    }
    // A name made only of invisible characters, or carrying one among
    // visible letters, is never shown.
    let tags: String = ['\u{e0061}', '\u{e0062}'].iter().collect();
    for invisible in [tags, "\u{ffa0}\u{ffa0}".to_owned(), "\u{3164}".to_owned()] {
        let manifest = serde_json::json!({ "author": invisible });
        assert_eq!(claimed_author(&manifest), None);
        let mixed = serde_json::json!({ "author": format!("Example{invisible} Maker") });
        assert_eq!(claimed_author(&mixed), None);
    }
    for punctuation in ["Example <Maker", "Example\"Maker", "Example: Maker", "  "] {
        let manifest = serde_json::json!({ "author": punctuation });
        assert_ne!(
            claimed_author(&manifest).as_deref(),
            Some(punctuation.trim()),
            "{punctuation:?}"
        );
    }
    assert_eq!(
        claimed_author(&serde_json::json!({ "author": "Émile O'Brien-Smith" })).as_deref(),
        Some("Émile O'Brien-Smith")
    );
    for refused in [
        serde_json::json!({ "author": "" }),
        serde_json::json!({ "author": "https://example.test" }),
        serde_json::json!({ "author": "x".repeat(MAX_AUTHOR + 1) }),
        serde_json::json!({ "author": ["Example Maker"] }),
        serde_json::json!({ "author": { "email": "maker@example.test" } }),
        serde_json::json!({}),
    ] {
        assert_eq!(claimed_author(&refused), None, "{refused}");
    }
    // An unreadable tarball still names no author and keeps its scripts
    // unread.
    let unread = npm_contents(b"not a tarball");
    assert_eq!(unread.scripts, Scripts::Unread);
    assert_eq!(unread.author, None);
}
