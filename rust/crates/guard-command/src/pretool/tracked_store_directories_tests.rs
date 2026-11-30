//! A project's own `.config` folder against the stores a home keeps there.

use super::{file_in_store_below, store_part};
use std::path::Path;

const HOME: &str = "/home/dev";
const PROJECT: &str = "/home/dev/Code/runner";

fn in_store(repository: &str, relative: &str) -> bool {
    file_in_store_below(
        Path::new(repository),
        Path::new(relative),
        Some(Path::new(HOME)),
    )
}

#[test]
fn a_project_settings_file_in_its_config_folder_is_not_a_store() {
    for relative in [
        ".config/nextest.toml",
        ".config/dotnet-tools.json",
        "crates/runner/.config/nextest.toml",
        ".CONFIG/Nextest.toml",
    ] {
        assert!(!in_store(PROJECT, relative), "{relative}");
    }
}

#[test]
fn a_config_folder_outside_a_project_below_home_stays_a_store() {
    // A dotfiles checkout of home itself, one above it, and no known home.
    assert!(in_store(HOME, ".config/nextest.toml"));
    assert!(in_store("/home", ".config/nextest.toml"));
    assert!(in_store("/srv/runner", ".config/nextest.toml"));
    assert!(file_in_store_below(
        Path::new(PROJECT),
        Path::new(".config/nextest.toml"),
        None
    ));
}

#[test]
fn a_tool_login_in_a_project_config_folder_stays_a_store() {
    for relative in [
        // Named the way a tool writes its login or settings.
        ".config/settings.toml",
        ".config/config.yaml",
        ".config/hosts.yml",
        ".config/credentials.json",
        ".config/auth.json",
        ".config/token.json",
        ".config/id_ed25519.json",
        ".config/server.pem",
        // A tool's own subfolder, nested or not on the store list.
        ".config/gh/state.yml",
        ".config/hcloud/cli.toml",
        ".config/configstore/update-notifier.json",
        // Hidden, or under a second store.
        ".config/.nextest.toml",
        ".config/.config/nextest.toml",
        ".aws/.config/nextest.toml",
        ".ssh/nextest.toml",
        "secrets/.config/nextest.toml",
        ".config/../.ssh/nextest.toml",
    ] {
        assert!(in_store(PROJECT, relative), "{relative}");
    }
}

#[test]
fn a_store_part_reads_every_component() {
    assert!(store_part(Path::new("a/.config/b")));
    assert!(store_part(Path::new(".SSH")));
    assert!(!store_part(Path::new("a/config/b")));
}
