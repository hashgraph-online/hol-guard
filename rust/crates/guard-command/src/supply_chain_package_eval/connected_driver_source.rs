//! Whether a connected driver's launch fetches one package from npm's public
//! registry.
//!
//! The connect record vouches for the bytes the public registry serves under
//! one package name and version. A launch that names a second package, or
//! that points npm at another registry, fetches something the record does not
//! cover, so it keeps its review. npm reads its registry from the command
//! line, from `npm_config_*` environment variables, and from every `.npmrc`
//! between the launch directory and the file system root plus the one in the
//! home folder, and from the global `etc/npmrc` under the install prefix of
//! the `node` that runs `npx`. A setting Guard cannot read, an unknown launch
//! directory or prefix, an assignment on the command line that changes npm's
//! environment, or a redirect to another config file counts as another
//! registry.

use std::io::Read;
use std::path::{Path, PathBuf};

use crate::command_launcher_floors::shlex_split;
use crate::package_intent_parser::runner_packages;
use crate::pretool::regular_file::open_regular;

use crate::package_intent_common::LAUNCH_KEEPS_NPM_ENVIRONMENT_KEY;

use super::contracts::optional_string;
use super::GuardArtifact;

/// The program that runs `npx`, whose install prefix holds npm's global
/// config file.
#[cfg(windows)]
pub(crate) const NODE_PROGRAM: &str = "node.exe";
#[cfg(not(windows))]
pub(crate) const NODE_PROGRAM: &str = "node";

/// The registry npm uses when nothing configures another one.
const PUBLIC_REGISTRY: &str = "https://registry.npmjs.org";
/// The largest `.npmrc` read. npm config files are a few lines long.
const NPMRC_READ_LIMIT: u64 = 64 * 1024;

/// Where a launch reads its npm configuration from.
#[derive(Debug, Clone, Default)]
pub(crate) struct LaunchSource {
    /// The directory the launch runs in.
    pub(crate) cwd: Option<PathBuf>,
    /// The home folder whose `.npmrc` npm reads.
    pub(crate) home: Option<PathBuf>,
    /// The environment the launch inherits.
    pub(crate) environment: Vec<(String, String)>,
    /// npm's global config files, or `None` when the install prefix is
    /// unknown.
    pub(crate) global_config: Option<Vec<PathBuf>>,
}

impl LaunchSource {
    /// The launch directory the shell resolved, else the workspace, and the
    /// home folder from the environment.
    pub(crate) fn for_artifact(artifact: &GuardArtifact, workspace_dir: Option<&Path>) -> Self {
        let cwd = optional_string(artifact.metadata.get("effective_cwd"))
            .map(PathBuf::from)
            .or_else(|| workspace_dir.map(Path::to_path_buf));
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let environment: Vec<(String, String)> = std::env::vars_os()
            .map(|(name, value)| {
                (
                    name.to_string_lossy().into_owned(),
                    value.to_string_lossy().into_owned(),
                )
            })
            .collect();
        let global_config = global_config_paths(&environment);
        Self {
            cwd,
            home,
            environment,
            global_config,
        }
    }
}

/// Where npm looks for its global config: `etc/npmrc` under the prefix of
/// the first `node` on the launch `PATH`. npm takes the prefix from node's
/// resolved location, so both the folder `PATH` names and the resolved one
/// are listed. `None` when no `node` is found, or when a relative or empty
/// `PATH` entry comes before it: the shell resolves that entry against the
/// launch folder, so which `node` runs is not known.
pub(crate) fn global_config_paths(environment: &[(String, String)]) -> Option<Vec<PathBuf>> {
    let path = environment
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("PATH"))
        .map(|(_, value)| value.as_str())?;
    let node = std::env::split_paths(path)
        .map(|folder| folder.is_absolute().then(|| folder.join(NODE_PROGRAM)))
        .find(|candidate| candidate.as_ref().is_none_or(|program| program.is_file()))??;
    let mut programs = vec![node.clone()];
    if let Ok(resolved) = std::fs::canonicalize(&node) {
        programs.push(resolved);
    }
    let mut paths = Vec::new();
    for program in programs {
        let Some(bin) = program.parent() else {
            continue;
        };
        paths.push(bin.join("etc").join("npmrc"));
        if let Some(prefix) = bin.parent() {
            paths.push(prefix.join("etc").join("npmrc"));
        }
    }
    Some(paths)
}

/// Why a launch of the connected version is not covered by the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SourceGap {
    /// The launch fetches another package as well.
    AnotherPackage,
    /// npm may fetch from a registry other than the public one.
    OtherRegistry,
}

/// `None` when the launch is `npx` fetching exactly one package from the
/// public registry, else what stands in the way.
pub(crate) fn source_gap(artifact: &GuardArtifact, source: &LaunchSource) -> Option<SourceGap> {
    let command = optional_string(artifact.metadata.get("redacted_command")).unwrap_or_default();
    let Ok(tokens) = shlex_split(&command) else {
        return Some(SourceGap::OtherRegistry);
    };
    let Some(start) = tokens.iter().position(|token| launch_name(token) == "npx") else {
        return Some(SourceGap::OtherRegistry);
    };
    if runner_packages(&tokens[start..]).len() != 1 {
        return Some(SourceGap::AnotherPackage);
    }
    let configured = !launch_keeps_npm_environment(artifact)
        || tokens[..start].iter().any(|token| sets_npm_config(token))
        || runner_options(&tokens[start + 1..]).any(names_registry_option)
        || environment_names_registry(&source.environment)
        || !npmrc_chain_is_public(source)
        || !global_config_is_public(source);
    configured.then_some(SourceGap::OtherRegistry)
}

/// Whether the parser saw the launch leave npm's environment as inherited.
/// The redacted command drops most assignments, so it cannot say this.
fn launch_keeps_npm_environment(artifact: &GuardArtifact) -> bool {
    artifact
        .runtime_private_metadata
        .get(LAUNCH_KEEPS_NPM_ENVIRONMENT_KEY)
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}

fn launch_name(token: &str) -> &str {
    Path::new(token)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(token)
}

/// An `npm_config_*` assignment before the runner, as in
/// `npm_config_registry=… npx …`. Any npm setting there is treated as a
/// change of source: it can also name another config file.
fn sets_npm_config(token: &str) -> bool {
    token.split_once('=').is_some_and(|(name, _)| {
        name.len() > "npm_config_".len()
            && name[.."npm_config_".len()].eq_ignore_ascii_case("npm_config_")
    })
}

/// The marker the package parser leaves in place of a whole token that held
/// a URL, so `--registry=https://…` reaches this module as the marker alone.
const REDACTED_URL_TOKEN: &str = "[REDACTED_URL]";

/// Runner options that take no value, so the token after one is not its
/// value.
const RUNNER_SWITCHES: [&str; 9] = [
    "-y",
    "--yes",
    "--no",
    "-q",
    "--quiet",
    "-s",
    "--silent",
    "--no-install",
    "--ignore-existing",
];

/// The runner's own options: every option before the executable, up to `--`.
/// A bare token after an option that may take a value, such as `-p`'s
/// package, is skipped as that value. A redacted URL token there was an
/// option whose name redaction removed.
fn runner_options(tokens: &[String]) -> impl Iterator<Item = &str> {
    let mut options = Vec::new();
    let mut previous_takes_value = false;
    for token in tokens {
        if token == "--" {
            break;
        }
        if token.starts_with('-') || token == REDACTED_URL_TOKEN {
            options.push(token.as_str());
            previous_takes_value = token.starts_with('-')
                && !token.contains('=')
                && !RUNNER_SWITCHES.contains(&token.as_str());
            continue;
        }
        if !previous_takes_value {
            break;
        }
        previous_takes_value = false;
    }
    options.into_iter()
}

/// An option that picks the registry or loads another config file. A
/// redacted URL among the runner's options may have named a registry, so it
/// counts as one.
fn names_registry_option(option: &str) -> bool {
    if option == REDACTED_URL_TOKEN {
        return true;
    }
    let name = option.split_once('=').map_or(option, |(name, _)| name);
    let name = name.trim_start_matches('-').to_ascii_lowercase();
    // npm reads `--no-<setting>` as `--<setting>=false`, so `--no-strict-ssl` turns off
    // certificate checks the way `--strict-ssl=false` does.
    let name = name.strip_prefix("no-").unwrap_or(&name);
    names_registry_setting(name) || names_download_setting(name) || names_execution_setting(name)
}

/// A setting that picks the registry or loads another config file.
fn names_registry_setting(name: &str) -> bool {
    name == "registry"
        || name.ends_with(":registry")
        || name == "userconfig"
        || name == "globalconfig"
        || name == "prefix"
}

/// A setting that can change what npm downloads for a pinned version without naming another
/// registry: a proxy, the certificates it trusts, or a cache it serves from. Any value keeps
/// the review, since a repository's own `.npmrc` can set them.
fn names_download_setting(name: &str) -> bool {
    matches!(
        name,
        "proxy"
            | "https-proxy"
            | "http-proxy"
            | "ca"
            | "cafile"
            | "strict-ssl"
            | "cache"
            | "offline"
            | "prefer-offline"
            | "cache-min"
            | "replace-registry-host"
    )
}

/// A setting that runs other code when npm starts the driver: the shell it runs scripts
/// with, options handed to every Node process, or a build tool it calls. `-c`/`--call`
/// and `-p`/`--package` make npx run a command other than the driver's own bin. The
/// driver's approval covers the driver, not code these name.
fn names_execution_setting(name: &str) -> bool {
    matches!(
        name,
        "script-shell"
            | "shell"
            | "node-options"
            | "node-gyp"
            | "onload-script"
            | "c"
            | "call"
            | "p"
            | "package"
    )
}

/// Whether the launch environment points npm elsewhere. `PREFIX` moves the
/// global config file the way `npm_config_prefix` does.
fn environment_names_registry(environment: &[(String, String)]) -> bool {
    environment.iter().any(|(name, value)| {
        let name = name.to_ascii_lowercase();
        if value.is_empty() {
            return false;
        }
        // `NODE_OPTIONS` reaches the driver's Node process the way npm's `node-options` does.
        if name == "prefix" || name == "node_options" {
            return true;
        }
        let Some(setting) = name.strip_prefix("npm_config_") else {
            return false;
        };
        let setting = setting.replace('_', "-");
        names_registry_setting(&setting)
            || names_download_setting(&setting)
            || names_execution_setting(&setting)
    })
}

/// Whether npm's global config files leave the registry public. An unknown
/// prefix does not.
fn global_config_is_public(source: &LaunchSource) -> bool {
    source
        .global_config
        .as_ref()
        .is_some_and(|paths| paths.iter().all(|path| npmrc_is_public(path)))
}

/// Whether every `.npmrc` the launch reads leaves the registry public.
fn npmrc_chain_is_public(source: &LaunchSource) -> bool {
    let (Some(cwd), Some(home)) = (&source.cwd, &source.home) else {
        return false;
    };
    if !cwd.is_absolute() || !home.is_absolute() {
        return false;
    }
    cwd.ancestors()
        .map(|folder| folder.join(".npmrc"))
        .chain(std::iter::once(home.join(".npmrc")))
        .all(|path| npmrc_is_public(&path))
}

fn npmrc_is_public(path: &Path) -> bool {
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) => {
            return matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            );
        }
    };
    if !metadata.is_file() || metadata.len() > NPMRC_READ_LIMIT {
        return false;
    }
    let mut bytes = Vec::new();
    let read =
        open_regular(path).and_then(|file| file.take(NPMRC_READ_LIMIT + 1).read_to_end(&mut bytes));
    if read.is_err() || bytes.len() as u64 > NPMRC_READ_LIMIT {
        return false;
    }
    String::from_utf8_lossy(&bytes)
        .split(['\n', '\r'])
        .all(line_is_public)
}

fn line_is_public(line: &str) -> bool {
    let text = line.trim().trim_start_matches('\u{feff}');
    if text.is_empty() || text.starts_with(['#', ';']) {
        return true;
    }
    let (raw_name, value) = text.split_once('=').unwrap_or((text, ""));
    let lowered = raw_name
        .trim()
        .trim_matches(['"', '\''])
        .trim()
        .to_ascii_lowercase();
    // npm reads `registry[]=` as an array entry of `registry`.
    let name = lowered.strip_suffix("[]").unwrap_or(&lowered).trim_end();
    if name.contains("${") {
        return false;
    }
    if names_download_setting(name) || names_execution_setting(name) {
        return false;
    }
    if !names_registry_setting(name) {
        return true;
    }
    if name.ends_with("config") {
        return false;
    }
    let value = value.trim().trim_matches(['"', '\'']).trim();
    value.trim_end_matches('/') == PUBLIC_REGISTRY
}
