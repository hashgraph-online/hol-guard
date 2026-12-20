use super::*;

fn always(_: &Path) -> bool {
    true
}

fn cache() -> PathBuf {
    PathBuf::from("/cache")
}

#[test]
fn a_node_or_go_install_grants_the_install_above_its_bin() {
    for tool in ["node", "go"] {
        let bin = cache().join(tool).join("1.2.3").join("x64").join("bin");
        assert_eq!(
            install_root(&bin, &cache(), always),
            Some(cache().join(tool).join("1.2.3").join("x64")),
            "{tool}"
        );
    }
}

#[test]
fn nothing_else_in_the_cache_is_granted() {
    for relative in [
        "Python/3.12.1/x64/bin",
        "Ruby/3.3.0/x64/bin",
        "node/1.2.3/x64/lib",
        "node/1.2.3/x64/bin/extra",
        "node/1.2.3/bin",
        "node/x64/bin",
        "node",
        "node/1.2.3/x64",
    ] {
        assert_eq!(
            install_root(&cache().join(relative), &cache(), always),
            None,
            "{relative}"
        );
    }
    assert_eq!(
        install_root(Path::new("/elsewhere/node/1.2.3/x64/bin"), &cache(), always),
        None
    );
}

#[test]
fn an_unsealed_directory_on_the_way_down_grants_nothing() {
    let bin = cache().join("node/1.2.3/x64/bin");
    for open in ["node", "node/1.2.3", "node/1.2.3/x64"] {
        let open = cache().join(open);
        assert_eq!(
            install_root(&bin, &cache(), |directory| directory != open),
            None,
            "{}",
            open.display()
        );
    }
}
