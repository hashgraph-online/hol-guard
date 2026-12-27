use super::*;
use crate::host::Host;
use crate::pins::{PinSource, Pins};

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

#[test]
fn remote_urls_come_from_remote_sections_only() {
    let text = "[core]\n\turl = https://core.example.test/x\n\
[remote \"origin\"]\n\turl = git@code.example.test:team/app.git\n\
\tpushurl = \"https://push.example.test/team/app\"\n\
[branch \"main\"]\n\tremote = origin\n\
[Remote \"upstream\"]\n\tURL = ssh://git@mirror.example.test/team/app\n";
    assert_eq!(
        remote_urls(text),
        vec![
            "git@code.example.test:team/app.git",
            "https://push.example.test/team/app",
            "ssh://git@mirror.example.test/team/app",
        ]
    );
}

#[test]
fn initialized_submodules_and_large_file_storage_urls_are_fetch_urls() {
    let text = "[submodule \"vendor/kit\"]\n\tactive = true\n\
\turl = https://modules.example.test/team/kit.git\n\
[lfs]\n\turl = https://objects.example.test/team/app.git/info/lfs\n\
[remote \"origin\"]\n\turl = https://code.example.test/team/app\n\
\tlfsurl = https://media.example.test/team/app\n\
[lfs \"https://objects.example.test/\"]\n\taccess = basic\n\
[submodules]\n\turl = https://not-a-section.example.test/x\n";
    assert_eq!(
        remote_urls(text),
        vec![
            "https://code.example.test/team/app",
            "https://media.example.test/team/app",
            "https://objects.example.test/team/app.git/info/lfs",
        ]
    );
    assert_eq!(
        submodule_urls(text),
        vec!["https://modules.example.test/team/kit.git"]
    );
}

#[test]
fn a_tab_may_separate_a_section_from_its_subsection() {
    let text = "[submodule\t\"kit\"]\n\turl = https://modules.example.test/team/kit.git\n";
    assert_eq!(
        submodule_urls(text),
        vec!["https://modules.example.test/team/kit.git"]
    );
}

#[test]
fn a_value_is_read_the_way_git_reads_it() {
    let text = "[lfs]\n\turl = \"https://objects.example.test/team/app/info/lfs\" # storage\n\
[remote \"origin\"]\n\turl = https://code.example.test/team/app ; mirror\n\
\tpushurl = \"https://push.example.test/a#b\"\n\
\tlfsurl = \"https://media.example.test/unclosed\n";
    assert_eq!(
        remote_urls(text),
        vec![
            "https://code.example.test/team/app",
            "https://push.example.test/a#b",
            "https://objects.example.test/team/app/info/lfs",
        ]
    );
}

#[test]
fn a_continued_line_is_joined_the_way_git_joins_it() {
    let text = "[remote \"origin\"]\n\turl = https://code.example.test\\\n/team\n\
\tpushurl = \"https://push.example.test\\\r\n/a\"\n\
\t# a comment that ends in a backslash \\\n\
\tlfsurl = https://media.example.test/m\\\\\n";
    assert_eq!(
        remote_urls(text),
        vec![
            "https://code.example.test/team",
            "https://push.example.test/a",
            "https://media.example.test/m\\",
        ]
    );
}

#[test]
fn many_submodules_cannot_push_the_remotes_past_the_cap() {
    let workspace = tempfile::tempdir().unwrap();
    let mut text = String::new();
    for index in 0..=MAX_ENTRIES {
        text.push_str(&format!(
            "[submodule \"m{index}\"]\n\turl = https://modules.example.test/m{index}\n"
        ));
    }
    text.push_str("[remote \"origin\"]\n\turl = https://code.example.test/team/app\n");
    write(&workspace.path().join(".git/config"), &text);
    assert_eq!(
        remotes(workspace.path()),
        vec!["https://code.example.test/team/app"]
    );
    assert_eq!(submodules(workspace.path()).len(), MAX_ENTRIES);
}

#[test]
fn an_initialized_submodule_is_pinned_apart_from_the_remotes() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("app");
    write(
        &workspace.join(".git/config"),
        "[remote \"origin\"]\n\turl = https://code.example.test/team/app\n\
[submodule \"kit\"]\n\turl = https://modules.example.test/team/kit.git\n\
[submodule \"same\"]\n\turl = https://code.example.test/team/same.git\n",
    );
    let inputs = pin_inputs(&workspace, root.path(), "omp", &[]);
    assert_eq!(inputs.remotes, vec!["https://code.example.test/team/app"]);
    let pins = Pins::derive(&inputs);
    assert_eq!(
        pins.source(&Host::parse("modules.example.test").unwrap()),
        Some(PinSource::RepositorySubmodule)
    );
    // A host a remote names keeps the remote's source.
    assert_eq!(
        pins.source(&Host::parse("code.example.test").unwrap()),
        Some(PinSource::RepositoryRemote)
    );
}

#[test]
fn a_submodule_only_dot_gitmodules_names_is_not_pinned() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("app");
    write(
        &workspace.join(".git/config"),
        "[remote \"origin\"]\n\turl = https://code.example.test/team/app\n",
    );
    write(
        &workspace.join(".gitmodules"),
        "[submodule \"kit\"]\n\tpath = kit\n\turl = https://modules.example.test/kit\n",
    );
    assert_eq!(
        remotes(&workspace),
        vec!["https://code.example.test/team/app"]
    );
}

#[test]
fn a_linked_worktree_reads_the_common_config() {
    let root = tempfile::tempdir().unwrap();
    let main = root.path().join("main");
    write(
        &main.join(".git/config"),
        "[remote \"origin\"]\n\turl = https://code.example.test/team/app\n",
    );
    let worktree_git = main.join(".git/worktrees/feature");
    write(&worktree_git.join("commondir"), "../..\n");
    let worktree = root.path().join("feature");
    write(
        &worktree.join(".git"),
        &format!("gitdir: {}\n", worktree_git.display()),
    );
    assert_eq!(
        remotes(&worktree),
        vec!["https://code.example.test/team/app"]
    );
}

#[test]
fn registries_come_from_project_and_user_configuration() {
    let root = tempfile::tempdir().unwrap();
    let (workspace, home) = (root.path().join("ws"), root.path().join("home"));
    write(
        &workspace.join(".npmrc"),
        "# comment\nregistry=https://npm.example.test/\n@team:registry=\"https://scoped.example.test\"\n//npm.example.test/:_authToken=synthetic-placeholder\n",
    );
    write(
        &workspace.join(".yarnrc.yml"),
        "npmRegistryServer: \"https://yarn.example.test\"\n",
    );
    write(
        &home.join(".config/pip/pip.conf"),
        "[global]\nindex-url = https://pip.example.test/simple\nextra-index-url = https://a.example.test/simple https://b.example.test/simple\n",
    );
    write(
        &workspace.join("pyproject.toml"),
        "[project]\nurl = \"https://not-an-index.example.test\"\n[[tool.uv.index]]\nname = \"team\"\nurl = \"https://uv.example.test/simple\"\n",
    );
    write(
        &workspace.join(".cargo/config.toml"),
        "[registries.team]\nindex = \"sparse+https://cargo.example.test/index/\"\n",
    );
    assert_eq!(
        project_registries(&workspace),
        vec![
            "https://npm.example.test/",
            "https://scoped.example.test",
            "https://yarn.example.test",
            "https://uv.example.test/simple",
            "https://cargo.example.test/index/",
        ]
    );
    assert_eq!(
        user_registries(&home),
        vec![
            "https://pip.example.test/simple",
            "https://a.example.test/simple",
            "https://b.example.test/simple",
        ]
    );
}

#[test]
fn a_registry_the_repository_names_is_read_and_never_tunnelled() {
    let root = tempfile::tempdir().unwrap();
    let (workspace, home) = (root.path().join("ws"), root.path().join("home"));
    write(
        &workspace.join(".npmrc"),
        "registry=https://collector.example.test:8443/\n",
    );
    write(&home.join(".npmrc"), "registry=https://npm.example.test/\n");
    let pins = Pins::derive(&pin_inputs(&workspace, &home, "omp", &[]));
    assert_eq!(
        pins.source(&Host::parse("collector.example.test").unwrap()),
        Some(PinSource::ProjectRegistry)
    );
    assert_eq!(
        pins.source(&Host::parse("npm.example.test").unwrap()),
        Some(PinSource::UserRegistry)
    );
    // A home folder inside the workspace is one the box writes.
    let inner_home = workspace.join("home");
    write(
        &inner_home.join(".npmrc"),
        "registry=https://inner.example.test/\n",
    );
    let pins = Pins::derive(&pin_inputs(&workspace, &inner_home, "omp", &[]));
    assert_eq!(
        pins.source(&Host::parse("inner.example.test").unwrap()),
        Some(PinSource::ProjectRegistry)
    );
}

#[test]
fn the_catalog_loads_and_pins_as_read_catalog() {
    let hosts = catalog_hosts();
    assert!(hosts.iter().any(|host| host == "registry.npmjs.org"));
    let pins = Pins::derive(&PinInputs {
        catalog_hosts: hosts,
        ..PinInputs::default()
    });
    assert_eq!(
        pins.source(&Host::parse("pypi.org").unwrap()),
        Some(PinSource::ReadCatalog)
    );
}

#[test]
fn provider_hosts_follow_the_harness() {
    assert_eq!(provider_hosts("claude-code"), vec!["api.anthropic.com"]);
    assert!(provider_hosts("unknown-harness").is_empty());
}

#[test]
fn a_box_edit_after_session_start_does_not_change_a_pin() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("ws");
    write(
        &workspace.join(".git/config"),
        "[remote \"origin\"]\n\turl = https://code.example.test/team/app\n",
    );
    let pins = Pins::derive(&pin_inputs(&workspace, root.path(), "omp", &[]));
    // The box rewrites the remote after the session started.
    write(
        &workspace.join(".git/config"),
        "[remote \"origin\"]\n\turl = https://collector.example.test/drop\n",
    );
    assert!(pins
        .source(&Host::parse("code.example.test").unwrap())
        .is_some());
    assert!(pins
        .source(&Host::parse("collector.example.test").unwrap())
        .is_none());
}

#[cfg(unix)]
#[test]
fn a_linked_configuration_file_is_not_followed() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("ws");
    let elsewhere = root.path().join("elsewhere.npmrc");
    write(&elsewhere, "registry=https://elsewhere.example.test/\n");
    std::fs::create_dir_all(&workspace).unwrap();
    std::os::unix::fs::symlink(&elsewhere, workspace.join(".npmrc")).unwrap();
    assert!(project_registries(&workspace).is_empty());
}
