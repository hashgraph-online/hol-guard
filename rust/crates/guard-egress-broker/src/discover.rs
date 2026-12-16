//! Pin discovery (GSB-T067): what a session's pins are derived from.
//!
//! The resident reads these files on the host when a session starts, before
//! any contained run of that session. The box reads none of them for the
//! broker, and a file the box changes later does not change a pin: the
//! broker keeps the set it was given until the session ends.
//!
//! - Repository remotes: `url` and `pushurl` of every `[remote]` section of
//!   the workspace's Git configuration, a linked worktree's common directory
//!   included.
//! - User registries, pinned: `registry` lines of the home `.npmrc`,
//!   `index-url` and `extra-index-url` of the user's pip configuration, and
//!   `index` of the home Cargo configuration.
//! - Project registries, read under the web-read rule and never tunnelled,
//!   because a repository can carry them: `registry` lines of the
//!   workspace `.npmrc`, `npmRegistryServer` in `.yarnrc.yml`, `url` of a
//!   `[[tool.uv.index]]` or `[[index]]` table, and `index` of the
//!   workspace Cargo configuration.
//! - Harness provider hosts: a fixed table by harness key.
//! - The read-host catalog: `data/read_hosts.json`.
//!
//! Every file is read with a size cap and never followed through a link.
//! A missing or unreadable file contributes nothing.

use std::io::Read;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::pins::PinInputs;

const MAX_FILE_BYTES: u64 = 256 * 1024;
/// The most raw entries one source contributes before `Pins::derive` caps
/// the total.
const MAX_ENTRIES: usize = 128;
const READ_HOSTS: &str = include_str!("../data/read_hosts.json");

#[derive(Deserialize)]
struct Catalog {
    schema: String,
    hosts: Vec<String>,
}

/// The read-host catalog's hosts.
pub fn catalog_hosts() -> Vec<String> {
    serde_json::from_str::<Catalog>(READ_HOSTS)
        .ok()
        .filter(|catalog| catalog.schema == "guard.egress-read-hosts.v1")
        .map(|catalog| catalog.hosts)
        .unwrap_or_default()
}

/// The hosts a harness's own client talks to, so a script that calls the
/// provider the agent already uses is not a web read.
pub fn provider_hosts(harness: &str) -> Vec<String> {
    let hosts: &[&str] = match harness {
        "claude-code" => &["api.anthropic.com"],
        "codex" => &["api.openai.com", "chatgpt.com"],
        "cursor" => &["api2.cursor.sh"],
        "grok" => &["api.x.ai"],
        _ => &[],
    };
    hosts.iter().map(|host| (*host).to_owned()).collect()
}

/// Everything one session's pins are derived from.
pub fn pin_inputs(
    workspace: &Path,
    home: &Path,
    harness: &str,
    development_ports: &[u16],
) -> PinInputs {
    PinInputs {
        remotes: remotes(workspace),
        // A home folder inside the workspace is one the box can write, so
        // its registries count as the project's.
        user_registries: if home.starts_with(workspace) {
            Vec::new()
        } else {
            user_registries(home)
        },
        project_registries: if home.starts_with(workspace) {
            [project_registries(workspace), user_registries(home)].concat()
        } else {
            project_registries(workspace)
        },
        provider_hosts: provider_hosts(harness),
        catalog_hosts: catalog_hosts(),
        development_ports: development_ports.to_vec(),
    }
}

/// The remote URLs of the workspace's repository.
pub fn remotes(workspace: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for config in git_configs(workspace) {
        if let Some(text) = read_capped(&config) {
            found.extend(remote_urls(&text));
        }
    }
    found.truncate(MAX_ENTRIES);
    found
}

/// The configuration files of the workspace's repository: `.git/config`, or
/// for a linked worktree the common directory's `config` and the worktree's
/// own `config.worktree`.
fn git_configs(workspace: &Path) -> Vec<PathBuf> {
    let dot_git = workspace.join(".git");
    let Ok(metadata) = std::fs::symlink_metadata(&dot_git) else {
        return Vec::new();
    };
    if metadata.is_dir() {
        return vec![dot_git.join("config")];
    }
    if !metadata.is_file() {
        return Vec::new();
    }
    let Some(pointer) = read_capped(&dot_git) else {
        return Vec::new();
    };
    let Some(git_dir) = pointer.trim().strip_prefix("gitdir:").map(str::trim) else {
        return Vec::new();
    };
    let git_dir = workspace.join(git_dir);
    let common = read_capped(&git_dir.join("commondir"))
        .map(|text| git_dir.join(text.trim()))
        .unwrap_or_else(|| git_dir.clone());
    vec![common.join("config"), git_dir.join("config.worktree")]
}

/// `url` and `pushurl` values inside `[remote "..."]` sections.
pub fn remote_urls(text: &str) -> Vec<String> {
    let mut in_remote = false;
    let mut found = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            let section = line.trim_start_matches('[').trim_start();
            in_remote = section
                .get(..6)
                .is_some_and(|word| word.eq_ignore_ascii_case("remote"))
                && section[6..].starts_with([' ', '"', '.']);
            continue;
        }
        if !in_remote {
            continue;
        }
        if let Some((name, value)) = line.split_once('=') {
            let name = name.trim();
            if name.eq_ignore_ascii_case("url") || name.eq_ignore_ascii_case("pushurl") {
                found.push(unquote(value.trim()).to_owned());
            }
        }
    }
    found
}

/// Registry URLs the project's own files name: `.npmrc`, `.yarnrc.yml`,
/// `uv.toml`, `pyproject.toml` and `.cargo/config.toml` in the workspace.
/// A repository can carry these files, so whoever wrote the repository
/// chose these hosts. They are read under the web-read rule, never tunnelled.
pub fn project_registries(workspace: &Path) -> Vec<String> {
    let mut found = Vec::new();
    if let Some(text) = read_capped(&workspace.join(".npmrc")) {
        found.extend(npmrc_registries(&text));
    }
    if let Some(text) = read_capped(&workspace.join(".yarnrc.yml")) {
        found.extend(keyed_values(&text, ':', &["npmRegistryServer"]));
    }
    for path in [workspace.join("uv.toml"), workspace.join("pyproject.toml")] {
        if let Some(text) = read_capped(&path) {
            found.extend(index_table_urls(&text));
        }
    }
    if let Some(text) = read_capped(&workspace.join(".cargo/config.toml")) {
        found.extend(cargo_indexes(&text));
    }
    found.truncate(MAX_ENTRIES);
    found
}

/// Registry URLs the user's own package-manager configuration names: the
/// home `.npmrc`, pip configuration and Cargo configuration. The box cannot
/// write these, so their hosts are pinned.
pub fn user_registries(home: &Path) -> Vec<String> {
    let mut found = Vec::new();
    if let Some(text) = read_capped(&home.join(".npmrc")) {
        found.extend(npmrc_registries(&text));
    }
    for path in [
        home.join(".config/pip/pip.conf"),
        home.join(".pip/pip.conf"),
        home.join("Library/Application Support/pip/pip.conf"),
    ] {
        if let Some(text) = read_capped(&path) {
            for value in keyed_values(&text, '=', &["index-url", "extra-index-url"]) {
                found.extend(value.split_whitespace().map(str::to_owned));
            }
        }
    }
    if let Some(text) = read_capped(&home.join(".cargo/config.toml")) {
        found.extend(cargo_indexes(&text));
    }
    found.truncate(MAX_ENTRIES);
    found
}

/// `index` values of a Cargo configuration, without a `sparse+` prefix.
fn cargo_indexes(text: &str) -> Vec<String> {
    keyed_values(text, '=', &["index"])
        .into_iter()
        .map(|value| strip_scheme_prefix(&value).to_owned())
        .collect()
}

/// `registry=` and `@scope:registry=` values of an `.npmrc`.
pub fn npmrc_registries(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with(['#', ';']) {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        let name = name.trim();
        if name == "registry" || (name.starts_with('@') && name.ends_with(":registry")) {
            found.push(unquote(value.trim()).to_owned());
        }
    }
    found
}

/// `url` values of `[[tool.uv.index]]` and `[[index]]` tables.
pub fn index_table_urls(text: &str) -> Vec<String> {
    let mut in_index = false;
    let mut found = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            let header: String = line.chars().filter(|c| !c.is_whitespace()).collect();
            in_index = header == "[[tool.uv.index]]" || header == "[[index]]";
            continue;
        }
        if in_index {
            found.extend(keyed_values(line, '=', &["url"]));
        }
    }
    found
}

/// The values of lines `name<separator>value` whose name is one of `names`.
fn keyed_values(text: &str, separator: char, names: &[&str]) -> Vec<String> {
    let mut found = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with(['#', ';']) {
            continue;
        }
        let Some((name, value)) = line.split_once(separator) else {
            continue;
        };
        if names.contains(&name.trim()) {
            let value = unquote(value.trim());
            if !value.is_empty() {
                found.push(value.to_owned());
            }
        }
    }
    found
}

fn unquote(value: &str) -> &str {
    let value = value.trim();
    for quote in ['"', '\''] {
        if let Some(inner) = value
            .strip_prefix(quote)
            .and_then(|rest| rest.strip_suffix(quote))
        {
            return inner;
        }
    }
    value
}

/// Cargo spells a sparse index `sparse+https://…` and a Git index
/// `registry+https://…`; the host is in the URL after the prefix.
fn strip_scheme_prefix(value: &str) -> &str {
    value
        .strip_prefix("sparse+")
        .or_else(|| value.strip_prefix("registry+"))
        .unwrap_or(value)
}

/// The file's text, when it is a regular file within the cap. A link is
/// not followed.
pub fn read_capped(path: &Path) -> Option<String> {
    read_within(path, MAX_FILE_BYTES)
}

/// [`read_capped`] with a cap of the caller's choosing.
pub fn read_within(path: &Path, cap: u64) -> Option<String> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > cap {
        return None;
    }
    let mut text = String::new();
    file.take(cap + 1).read_to_string(&mut text).ok()?;
    Some(text)
}

#[cfg(test)]
#[path = "discover_tests.rs"]
mod tests;
