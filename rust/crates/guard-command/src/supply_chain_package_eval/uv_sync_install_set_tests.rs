use std::collections::BTreeSet;

use super::uv_sync_install_set::{
    normalize_python_name, uv_environment_is_neutral, uv_sync_install_set,
};

const PYPROJECT: &str = r#"
[project]
name = "demo-app"
version = "0.1.0"
dependencies = ["http-client"]

[project.optional-dependencies]
scanner = ["scanner-kit"]
proxy = ["http-client[socks]"]

[dependency-groups]
ci-test = ["test-runner"]
dev = ["type-checker"]
"#;

const LOCK: &str = r#"
version = 1

[[package]]
name = "demo-app"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "http-client" }]

[package.optional-dependencies]
scanner = [{ name = "scanner-kit" }]
proxy = [{ name = "http-client", extra = ["socks"] }]

[package.dev-dependencies]
ci-test = [{ name = "test-runner" }]
dev = [{ name = "type-checker" }]

[[package]]
name = "http-client"
version = "2.0.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "cert-bundle" }]

[package.optional-dependencies]
socks = [{ name = "Socks_Proxy" }]

[[package]]
name = "cert-bundle"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "socks-proxy"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "scanner-kit"
version = "3.0.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "flagged-llm-client" }]

[[package]]
name = "flagged-llm-client"
version = "9.9.9"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "test-runner"
version = "8.0.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "type-checker"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }
"#;

fn tokens(command: &str) -> Vec<String> {
    command.split_whitespace().map(str::to_owned).collect()
}

fn installed(command: &str) -> Option<BTreeSet<String>> {
    uv_sync_install_set(&tokens(command), Some(PYPROJECT), LOCK)
}

fn names(list: &[&str]) -> BTreeSet<String> {
    list.iter().map(|name| (*name).to_owned()).collect()
}

#[test]
fn a_group_only_sync_leaves_the_unselected_extra_out() {
    let set =
        installed("uv sync --frozen --no-dev --group ci-test --no-install-project --python 3.12")
            .expect("modelled sync");
    assert_eq!(
        set,
        names(&["demo-app", "http-client", "cert-bundle", "test-runner"])
    );
    assert!(!set.contains("flagged-llm-client"));
    assert!(!set.contains("scanner-kit"));
    assert!(
        !set.contains("type-checker"),
        "--no-dev drops the default group"
    );
}

#[test]
fn a_selected_extra_and_its_dependencies_stay_in_review() {
    for command in [
        "uv sync --frozen --extra scanner",
        "uv sync --locked --extra=scanner",
        "uv sync --frozen --all-extras",
        "uv sync --frozen --extra proxy,scanner",
    ] {
        let set = installed(command).expect(command);
        assert!(set.contains("scanner-kit"), "{command}");
        assert!(set.contains("flagged-llm-client"), "{command}");
    }
}

#[test]
fn the_default_dev_group_is_installed_unless_turned_off() {
    let set = installed("uv sync --frozen").expect("plain frozen sync");
    assert!(set.contains("type-checker"));
    assert!(!set.contains("test-runner"));
    let all = installed("uv sync --frozen --all-groups").expect("all groups");
    assert!(all.contains("type-checker") && all.contains("test-runner"));
    let none = installed("uv sync --frozen --no-default-groups").expect("no defaults");
    assert!(!none.contains("type-checker"));
    let removed = installed("uv sync --frozen --no-group dev").expect("no-group");
    assert!(!removed.contains("type-checker"));
}

#[test]
fn only_group_installs_the_group_without_the_project_dependencies() {
    let set = installed("uv sync --frozen --only-group ci-test").expect("only-group");
    assert_eq!(set, names(&["demo-app", "test-runner"]));
    let dev = installed("uv sync --frozen --only-dev").expect("only-dev");
    assert_eq!(dev, names(&["demo-app", "type-checker"]));
}

#[test]
fn an_extra_on_a_dependency_follows_that_package_extra() {
    let set = installed("uv sync --frozen --extra proxy").expect("proxy extra");
    assert!(
        set.contains("socks-proxy"),
        "names normalize across - _ and case"
    );
    let plain = installed("uv sync --frozen").expect("plain");
    assert!(!plain.contains("socks-proxy"));
}

#[test]
fn default_groups_setting_replaces_dev() {
    let pyproject = format!("{PYPROJECT}\n[tool.uv]\ndefault-groups = [\"ci-test\"]\n");
    let set = uv_sync_install_set(&tokens("uv sync --frozen"), Some(&pyproject), LOCK)
        .expect("listed defaults");
    assert!(set.contains("test-runner") && !set.contains("type-checker"));
    let all = format!("{PYPROJECT}\n[tool.uv]\ndefault-groups = \"all\"\n");
    let set =
        uv_sync_install_set(&tokens("uv sync --frozen"), Some(&all), LOCK).expect("all defaults");
    assert!(set.contains("test-runner") && set.contains("type-checker"));
    let dev = uv_sync_install_set(
        &tokens("uv sync --frozen --dev"),
        Some(&format!("{PYPROJECT}\n[tool.uv]\ndefault-groups = []\n")),
        LOCK,
    )
    .expect("--dev with empty defaults");
    assert!(dev.contains("type-checker"));
}

#[test]
fn anything_unmodelled_keeps_the_whole_lock_in_review() {
    for command in [
        "uv sync",
        "uv sync --group ci-test",
        "uv sync --frozen --package demo-app",
        "uv sync --frozen --all-packages",
        "uv sync --frozen --script tool.py",
        "uv sync --frozen --some-future-flag",
        "uv sync --frozen --extra missing",
        "uv sync --frozen --group missing",
        "uv sync --frozen --no-dev=true",
        "UV_EXTRA=x uv sync --frozen",
        "uv --directory sub sync --frozen",
        "uv sync --frozen --directory member",
        "uv sync --frozen --project=member",
        "uv sync --frozen --config-file custom.toml",
        "uv pip sync --frozen",
        "uv sync --frozen --extra",
        "uv sync --frozen --python $SYNC_ARGS",
        "uv sync --frozen --python `pick`",
        "uv sync --frozen --group ci-*",
    ] {
        assert_eq!(installed(command), None, "{command}");
    }
}

#[test]
fn a_lock_without_one_project_root_keeps_the_whole_lock_in_review() {
    let command = tokens("uv sync --frozen");
    assert_eq!(
        uv_sync_install_set(&command, Some(PYPROJECT), "not toml ["),
        None
    );
    let no_root = LOCK.replace(
        "source = { editable = \".\" }",
        "source = { registry = \"x\" }",
    );
    assert_eq!(
        uv_sync_install_set(&command, Some(PYPROJECT), &no_root),
        None
    );
    let two_roots = format!(
        "{LOCK}\n[[package]]\nname = \"other-root\"\nversion = \"1\"\nsource = {{ virtual = \".\" }}\n"
    );
    assert_eq!(
        uv_sync_install_set(&command, Some(PYPROJECT), &two_roots),
        None
    );
    let dangling = LOCK.replace(
        "[{ name = \"cert-bundle\" }]",
        "[{ name = \"not-locked\" }]",
    );
    assert_eq!(
        uv_sync_install_set(&command, Some(PYPROJECT), &dangling),
        None
    );
}

#[test]
fn a_full_path_to_uv_is_still_uv() {
    let set = uv_sync_install_set(
        &tokens("/opt/tools/bin/uv sync --frozen --no-dev"),
        Some(PYPROJECT),
        LOCK,
    )
    .expect("path to uv");
    assert!(!set.contains("flagged-llm-client"));
}

#[test]
fn python_names_normalize_like_pep_503() {
    assert_eq!(normalize_python_name("Socks_Proxy"), "socks-proxy");
    assert_eq!(normalize_python_name("a.b__c--D"), "a-b-c-d");
}

#[test]
fn only_python_targets_named_out_of_scope_are_dropped() {
    use super::uv_sync_install_set::target_out_of_scope;
    let out = names(&["flagged-llm-client"]);
    let target = |ecosystem: &str, name: &str| {
        serde_json::json!({"ecosystem": ecosystem, "name": name, "package_name": name})
            .as_object()
            .cloned()
            .expect("object")
    };
    assert!(target_out_of_scope(
        &out,
        &target("pypi", "Flagged_LLM_Client")
    ));
    assert!(!target_out_of_scope(&out, &target("pypi", "http-client")));
    assert!(!target_out_of_scope(
        &out,
        &target("npm", "flagged-llm-client")
    ));
}

#[test]
fn every_locked_version_of_a_name_contributes_its_requested_extra() {
    let lock = LOCK.replace(
        "[[package]]\nname = \"cert-bundle\"",
        "[[package]]\nname = \"http-client\"\nversion = \"3.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n\n[package.optional-dependencies]\nsocks = [{ name = \"type-checker\" }]\n\n[[package]]\nname = \"cert-bundle\"",
    );
    let set = uv_sync_install_set(
        &tokens("uv sync --frozen --no-dev --extra proxy"),
        Some(PYPROJECT),
        &lock,
    )
    .expect("two locked versions");
    assert!(set.contains("socks-proxy"), "first version's extra");
    assert!(set.contains("type-checker"), "second version's extra");
}

#[test]
fn a_group_that_names_the_project_pulls_in_its_dependencies() {
    let lock = LOCK.replace(
        "ci-test = [{ name = \"test-runner\" }]",
        "ci-test = [{ name = \"test-runner\" }, { name = \"demo-app\", extra = [\"scanner\"] }]",
    );
    let set = uv_sync_install_set(
        &tokens("uv sync --frozen --only-group ci-test"),
        Some(PYPROJECT),
        &lock,
    )
    .expect("self-referencing group");
    assert!(set.contains("http-client"), "project dependencies");
    assert!(
        set.contains("flagged-llm-client"),
        "project extra named by the group"
    );
}

#[test]
fn a_uv_setting_that_can_select_packages_keeps_the_whole_lock_in_review() {
    let env = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    };
    assert!(uv_environment_is_neutral(env(&[
        ("PATH", "/usr/bin"),
        ("UV_CACHE_DIR", "/tmp/cache"),
        ("UV_PYTHON", "3.12"),
        ("UV_PROJECT", ""),
    ])));
    for name in [
        "UV_PROJECT",
        "UV_CONFIG_FILE",
        "UV_NO_DEV",
        "UV_SOME_FUTURE_SETTING",
    ] {
        assert!(!uv_environment_is_neutral(env(&[(name, "x")])), "{name}");
    }
    assert!(
        !uv_environment_is_neutral(env(&[("UV_PROJECT", " ")])),
        "a whitespace value is still a setting"
    );
}
