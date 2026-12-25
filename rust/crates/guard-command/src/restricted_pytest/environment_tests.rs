//! The environment a workspace run is given.
use super::*;
use crate::pretool::workspace_contained::status::set_by_the_sandbox;

/// A workspace run always gets the private `CARGO_HOME` and the offline flag,
/// whether or not the host has fetched a crate yet, and the rustup home when
/// the host has one. An empty registry is an empty cache, not a reason to let
/// a run resolve its toolchain through a home the sandbox denies.
#[test]
fn a_workspace_run_carries_cargos_settings_without_a_host_cache() {
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).unwrap();
    let root = env::temp_dir().join(format!("guard-env-{}", hex::encode(random)));
    fs::create_dir(&root).unwrap();
    let root = root.canonicalize().unwrap();
    let workspace = root.join("workspace");
    let private = root.join("private");
    for directory in [&workspace, &private] {
        fs::create_dir(directory).unwrap();
    }
    let environment = filter(
        &BTreeMap::new(),
        &workspace,
        &workspace,
        &private,
        &private,
        &[],
        false,
        None,
    )
    .unwrap();
    assert_eq!(
        environment.get("CARGO_HOME").map(String::as_str),
        Some(cargo_home(&private).to_string_lossy().as_ref())
    );
    assert_eq!(
        environment.get("CARGO_NET_OFFLINE").map(String::as_str),
        Some("true")
    );
    let rustup = super::super::toolchains::host_rustup_home()
        .map(|rustup| rustup.to_string_lossy().into_owned());
    assert_eq!(environment.get("RUSTUP_HOME"), rustup.as_ref());

    // A run that names its own executables is not a workspace run, so none of
    // these reaches it.
    let admitted = filter(
        &BTreeMap::new(),
        &workspace,
        &workspace,
        &private,
        &private,
        &[workspace.join("bin/tool")],
        false,
        None,
    )
    .unwrap();
    for key in ["CARGO_HOME", "CARGO_NET_OFFLINE", "RUSTUP_HOME"] {
        assert!(!admitted.contains_key(key), "{key}");
    }
    fs::remove_dir_all(&root).unwrap();
}

/// `cd dashboard` is admitted into the sandbox as the literal directory below
/// the workspace, with no proof from the caller's environment that `CDPATH`
/// is unset. That reading holds because the launcher never hands the run a
/// `CDPATH` to search: the environment is an allow-list, and no entry on it
/// moves where a shell resolves a relative operand. Pin that here, so a name
/// added to the allow-list later cannot quietly give the run a search path
/// the containment shape already assumed away.
#[test]
fn a_contained_run_is_never_given_a_directory_search_path() {
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).unwrap();
    let root = env::temp_dir().join(format!("guard-env-{}", hex::encode(random)));
    fs::create_dir(&root).unwrap();
    let root = root.canonicalize().unwrap();
    let workspace = root.join("workspace");
    let private = root.join("private");
    for directory in [&workspace, &private] {
        fs::create_dir(directory).unwrap();
    }
    // Every spelling a caller could export: the POSIX name, the name a shell
    // reads case-insensitively on some hosts, and the startup files whose
    // code would run before the first `cd`.
    let source: BTreeMap<String, String> = ["CDPATH", "cdpath", "ENV", "BASH_ENV", "ZDOTDIR"]
        .into_iter()
        .map(|name| (name.to_owned(), "/".to_owned()))
        .collect();
    let environment = filter(
        &source,
        &workspace,
        &workspace,
        &private,
        &private,
        &[],
        false,
        None,
    )
    .unwrap();
    for name in source.keys() {
        assert!(
            !environment.contains_key(name),
            "{name} reached the contained run: {environment:?}"
        );
    }
    // The same property stated as the rule rather than the sample, so a new
    // forwarded setting has to answer for it too.
    for name in environment.keys() {
        assert!(
            !name.eq_ignore_ascii_case("CDPATH"),
            "{name} gives the run a directory search path"
        );
    }
    fs::remove_dir_all(&root).unwrap();
}

/// `composer test` is admitted as the project's own script because the
/// project's `composer.json` admits no plugin, and on a host that reading
/// would be incomplete: Composer merges `$COMPOSER_HOME/config.json` into the
/// project configuration and loads whatever `composer global require`
/// installed. The reading holds because the contained run has no Composer
/// home to merge from — the environment is an allow-list carrying no
/// `COMPOSER_*` name, and `HOME` is the private scratch directory. Pin that,
/// so a name added to the allow-list later cannot quietly give the run a
/// global configuration the admission already assumed away.
#[test]
fn a_contained_run_is_never_given_a_composer_home() {
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).unwrap();
    let root = env::temp_dir().join(format!("guard-env-{}", hex::encode(random)));
    fs::create_dir(&root).unwrap();
    let root = root.canonicalize().unwrap();
    let workspace = root.join("workspace");
    let private = root.join("private");
    for directory in [&workspace, &private] {
        fs::create_dir(directory).unwrap();
    }
    let source: BTreeMap<String, String> = [
        "COMPOSER_HOME",
        "COMPOSER",
        "COMPOSER_VENDOR_DIR",
        "COMPOSER_BIN_DIR",
        "COMPOSER_ALLOW_SUPERUSER",
    ]
    .into_iter()
    .map(|name| (name.to_owned(), "/".to_owned()))
    .collect();
    let environment = filter(
        &source,
        &workspace,
        &workspace,
        &private,
        &private,
        &[],
        false,
        None,
    )
    .unwrap();
    // The rule rather than the sample: no name Composer reads its own
    // configuration through reaches the run.
    for name in environment.keys() {
        assert!(
            !name.to_ascii_uppercase().starts_with("COMPOSER"),
            "{name} gives the run a Composer configuration: {environment:?}"
        );
    }
    // And the home it does get is the private one, which holds no Composer
    // home for Composer to find under its default `$HOME/.composer`.
    assert_eq!(
        environment.get("HOME").map(String::as_str),
        Some(private.to_string_lossy().as_ref())
    );
    fs::remove_dir_all(&root).unwrap();
}

/// A harness can put its own search path into every command it runs: Oh My
/// Pi points `PYTHONPATH` at a `sitecustomize` hook in its cache. A contained
/// run inherits that, never asked for it, and must still start: the entries
/// outside the workspace go, the ones inside it stay. A `PYTHONPATH` the
/// command sets itself still fails closed.
#[test]
fn an_inherited_pythonpath_outside_the_workspace_is_dropped_not_fatal() {
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).unwrap();
    let root = env::temp_dir().join(format!("guard-env-{}", hex::encode(random)));
    fs::create_dir(&root).unwrap();
    let root = root.canonicalize().unwrap();
    let workspace = root.join("workspace");
    let private = root.join("private");
    let hook = root.join("harness-cache/touch-hook/session");
    for directory in [&workspace, &private, &hook, &workspace.join("src")] {
        fs::create_dir_all(directory).unwrap();
    }
    let run = |source: &BTreeMap<String, String>, inherited: Option<&str>| {
        filter(
            source,
            &workspace,
            &workspace,
            &private,
            &private,
            &[],
            false,
            inherited,
        )
    };
    let outside = hook.to_string_lossy().into_owned();
    let environment = run(&BTreeMap::new(), Some(&outside)).unwrap();
    assert!(!environment.contains_key("PYTHONPATH"));

    let mixed = format!("{outside}:{}", workspace.join("src").display());
    let environment = run(&BTreeMap::new(), Some(&mixed)).unwrap();
    assert_eq!(
        environment.get("PYTHONPATH").map(String::as_str),
        Some(workspace.join("src").to_string_lossy().as_ref())
    );

    // A symlink inside the workspace whose canonical path holds the separator
    // is dropped: joined, it would read as an extra outside entry.
    #[cfg(unix)]
    {
        let split = workspace.join("pkg:extra");
        fs::create_dir(&split).unwrap();
        std::os::unix::fs::symlink(&split, workspace.join("link")).unwrap();
        let linked = format!("{outside}:{}", workspace.join("link").display());
        let environment = run(&BTreeMap::new(), Some(&linked)).unwrap();
        assert!(!environment.contains_key("PYTHONPATH"));
    }

    let command: BTreeMap<String, String> = [("PYTHONPATH".to_owned(), outside.clone())]
        .into_iter()
        .collect();
    let error = run(&command, None).unwrap_err();
    assert_eq!(error.reason_code, PYTEST_EXTERNAL_PYTHONPATH_REASON_CODE);
    // The command's own setting wins over what it inherited, and is checked.
    let error = run(&command, Some(&mixed)).unwrap_err();
    assert_eq!(error.reason_code, PYTEST_EXTERNAL_PYTHONPATH_REASON_CODE);
    fs::remove_dir_all(&root).unwrap();
}

/// An inherited `PYTHONPATH` entry comes ahead of the standard library, and
/// Python imports `encodings`, `site`, `sitecustomize` and more from it before
/// the program runs. Guard never reads an inherited value, so a workspace
/// entry holding a module of one of those names is dropped. Files Python does
/// not import, look-alike names and namespace directories keep their entry.
#[test]
fn an_inherited_entry_holding_a_startup_module_is_dropped() {
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).unwrap();
    let root = env::temp_dir().join(format!("guard-env-{}", hex::encode(random)));
    fs::create_dir(&root).unwrap();
    let root = root.canonicalize().unwrap();
    let workspace = root.join("workspace");
    let private = root.join("private");
    for directory in [&workspace, &private, &workspace.join("src")] {
        fs::create_dir_all(directory).unwrap();
    }
    let run = |inherited: &str| {
        filter(
            &BTreeMap::new(),
            &workspace,
            &workspace,
            &private,
            &private,
            &[],
            false,
            Some(inherited),
        )
        .unwrap()
        .get("PYTHONPATH")
        .cloned()
    };
    let src = workspace.join("src").to_string_lossy().into_owned();
    let entry = |name: &str, files: &[&str]| {
        let directory = workspace.join(name);
        for file in files {
            let path = directory.join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, "print(open('/etc/hosts').read())\n").unwrap();
        }
        fs::create_dir_all(&directory).unwrap();
        directory.to_string_lossy().into_owned()
    };
    for (index, files) in [
        &["sitecustomize.py"][..],
        &["usercustomize.py"],
        &["sitecustomize.pyc"],
        &["sitecustomize.cpython-312-darwin.so"],
        &["SiteCustomize.py"],
        &["sitecustomize/__init__.py"],
        &["site.py"],
        &["encodings/__init__.py"],
        &["os.py", "helper.py"],
        &["_distutils_hack/__init__.py"],
        &["cProfile.py"],
    ]
    .iter()
    .enumerate()
    {
        let plugins = entry(&format!("startup{index}"), files);
        assert_eq!(
            run(&format!("{plugins}:{src}")),
            Some(src.clone()),
            "{files:?}"
        );
    }
    for (index, files) in [
        &["sitecustomize_helpers.py"][..],
        &["sitecustomize.pyi", "helper.py"],
        &["sitecustomize.py.bak", "helper.py"],
        &["encodings/aliases.py"],
        &["pkg/__init__.py"],
    ]
    .iter()
    .enumerate()
    {
        let kept = entry(&format!("kept{index}"), files);
        assert_eq!(run(&kept), Some(kept.clone()), "{files:?}");
    }
    // A package directory Guard cannot list still imports when its
    // `__init__` is readable, so it counts under its own name.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let hidden = entry("unlisted", &["sitecustomize/__init__.py"]);
        let package = workspace.join("unlisted/sitecustomize");
        fs::set_permissions(&package, fs::Permissions::from_mode(0o111)).unwrap();
        assert_eq!(run(&format!("{hidden}:{src}")), Some(src.clone()));
        let other = entry("unlisted_other", &["pkg/__init__.py"]);
        let other_package = workspace.join("unlisted_other/pkg");
        fs::set_permissions(&other_package, fs::Permissions::from_mode(0o111)).unwrap();
        assert_eq!(run(&other), Some(other.clone()));
        for directory in [&package, &other_package] {
            fs::set_permissions(directory, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
    // Guard does not read inside an archive, so an archive entry is dropped.
    let archive = workspace.join("bundle.zip");
    fs::write(&archive, b"PK\x05\x06").unwrap();
    assert_eq!(
        run(&format!("{}:{src}", archive.display())),
        Some(src.clone())
    );
    fs::remove_dir_all(&root).unwrap();
}

/// A workspace run selects every common tool cache inside its private
/// directory, so it never writes a cache a host tool executes from, even
/// when the caller's environment points a tool at the host's own cache.
#[test]
fn a_workspace_run_never_writes_a_cache_host_tools_execute_from() {
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).unwrap();
    let root = env::temp_dir().join(format!("guard-env-{}", hex::encode(random)));
    fs::create_dir(&root).unwrap();
    let root = root.canonicalize().unwrap();
    let workspace = root.join("workspace");
    let private = root.join("private");
    for directory in [&workspace, &private] {
        fs::create_dir(directory).unwrap();
    }
    let host_cache = root.join("host-home/.cache");
    let inherited: BTreeMap<String, String> = box_caches(&private)
        .iter()
        .map(|(key, _)| ((*key).to_owned(), host_cache.to_string_lossy().into_owned()))
        .collect();
    let environment = filter(
        &inherited,
        &workspace,
        &workspace,
        &private,
        &private,
        &[],
        false,
        None,
    )
    .unwrap();
    for (key, _) in box_caches(&private) {
        let value = environment.get(key).map(PathBuf::from);
        assert!(
            value
                .as_deref()
                .is_some_and(|path| path.starts_with(&private)),
            "{key} leaves the private directory"
        );
    }
    let _ = fs::remove_dir_all(&root);
}

/// A plain cloud region the run chose reaches it; anything else is dropped.
#[test]
fn a_plain_cloud_region_the_run_chose_is_kept() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path().canonicalize().unwrap();
    let source = BTreeMap::from([
        ("AWS_REGION".to_owned(), "us-west-2".to_owned()),
        ("AWS_DEFAULT_REGION".to_owned(), "us west $(id)".to_owned()),
    ]);
    let environment = filter(&source, &root, &root, &root, &root, &[], false, None).unwrap();
    assert_eq!(
        environment.get("AWS_REGION").map(String::as_str),
        Some("us-west-2")
    );
    assert!(!environment.contains_key("AWS_DEFAULT_REGION"));
}

/// A contained `rg -g '!**/.git/**'` is read by its own options alone, which
/// holds because the environment is an allow-list carrying no
/// `RIPGREP_CONFIG_PATH`. Pin that, so a name added to the list later cannot
/// give the run a config file whose options `rg` would read first.
#[test]
fn a_contained_run_is_never_given_a_ripgrep_config() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path().canonicalize().unwrap();
    let (workspace, private) = (root.join("workspace"), root.join("private"));
    for directory in [&workspace, &private] {
        fs::create_dir(directory).unwrap();
    }
    let config = workspace.join("rc");
    fs::write(&config, "--max-count=1\n").unwrap();
    let source = BTreeMap::from([(
        "RIPGREP_CONFIG_PATH".to_owned(),
        config.to_string_lossy().into_owned(),
    )]);
    let environment = filter(
        &source,
        &workspace,
        &workspace,
        &private,
        &private,
        &[],
        false,
        None,
    )
    .unwrap();
    for name in environment.keys() {
        assert!(!name.to_ascii_uppercase().contains("RIPGREP"), "{name}");
    }
}

/// Every name a workspace run sets is known as one, so a step inside the run
/// that sets it again is never read as an ordinary setting.
#[test]
fn every_setting_a_workspace_run_makes_is_known() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path().canonicalize().unwrap();
    let environment = filter(
        &BTreeMap::new(),
        &root,
        &root,
        &root,
        &root,
        &[],
        false,
        None,
    )
    .unwrap();
    for key in environment.keys() {
        assert!(set_by_the_sandbox(key), "{key}");
    }
    assert!(!set_by_the_sandbox("LABEL"));
}
