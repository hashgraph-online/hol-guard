use super::*;

#[test]
fn an_image_name_carries_its_registry() {
    for (reference, host) in [
        ("app", "docker.io"),
        ("example/app:1", "docker.io"),
        ("example/app@sha256:abcd", "docker.io"),
        ("registry.example.test/team/app:1", "registry.example.test"),
        ("Registry.Example.Test:5000/app", "registry.example.test"),
        ("localhost/app", "localhost"),
        ("localhost:5000/app", "localhost"),
        ("Localhost/app", "localhost"),
        ("Internal/app", "internal"),
    ] {
        assert_eq!(registry(reference).as_deref(), Some(host), "{reference}");
    }
    for reference in [
        "",
        "/app",
        "app name",
        "a\r\nb/app",
        ":5000/app",
        "[::1]/app",
    ] {
        assert_eq!(registry(reference), None, "{reference:?}");
    }
}

#[test]
fn a_pull_names_exactly_one_image() {
    assert_eq!(
        pull("fromImage=registry.example.test%2Fapp&tag=1"),
        Decision::Registry("registry.example.test".to_owned())
    );
    assert_eq!(
        pull("FROMIMAGE=app"),
        Decision::Registry("docker.io".to_owned())
    );
    for query in [
        "tag=1",
        "fromImage=a&fromImage=b",
        "fromImage=a;b",
        "fromImage=",
    ] {
        assert!(matches!(pull(query), Decision::Held(_)), "{query}");
    }
}

#[test]
fn a_distribution_lookup_names_its_registry() {
    assert_eq!(
        distribution(&["distribution", "registry.example.test", "app", "json"]),
        Decision::Registry("registry.example.test".to_owned())
    );
    assert_eq!(
        distribution(&["distribution", "example", "app:1", "json"]),
        Decision::Registry("docker.io".to_owned())
    );
    assert!(matches!(
        distribution(&["distribution", "json"]),
        Decision::Held(_)
    ));
}

#[test]
fn the_default_registry_has_three_names() {
    for host in ["docker.io", "index.docker.io", "registry-1.docker.io"] {
        assert!(default_registry(host));
    }
    assert!(!default_registry("registry.example.test"));
}
