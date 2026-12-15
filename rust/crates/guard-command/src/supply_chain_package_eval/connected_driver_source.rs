//! Whether a connected driver's launch fetches one package from npm's public
//! registry.
//!
//! The connect record vouches for the bytes the public registry serves under
//! one package name and version. A launch that names a second package, or
//! that points npm at another registry, fetches something the record does not
//! cover, so it keeps its review. npm reads its registry from the command
//! line, from `npm_config_*` environment variables, and from every `.npmrc`
//! between the launch directory and the file system root plus the one in the
//! home folder. A setting Guard cannot read, an unknown launch directory, or a
//! redirect to another config file counts as another registry. npm's global
//! config file is not read: where it lives depends on npm's install prefix.

use std::io::Read;
use std::path::{Path, PathBuf};

use crate::command_launcher_floors::shlex_split;
use crate::package_intent_parser::runner_packages;
use crate::pretool::regular_file::open_regular;

use super::contracts::optional_string;
use super::GuardArtifact;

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
}

impl LaunchSource {
    /// The launch directory the shell resolved, else the workspace, and the
    /// home folder from the environment.
    pub(crate) fn for_artifact(artifact: &GuardArtifact, workspace_dir: Option<&Path>) -> Self {
        let cwd = optional_string(artifact.metadata.get("effective_cwd"))
            .map(PathBuf::from)
            .or_else(|| workspace_dir.map(Path::to_path_buf));
        let home = std::env::var_os("HOME").map(PathBuf::from);
        Self { cwd, home }
    }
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
    let configured = tokens[..start].iter().any(|token| sets_npm_config(token))
        || runner_options(&tokens[start + 1..]).any(names_registry_option)
        || environment_names_registry()
        || !npmrc_chain_is_public(source);
    configured.then_some(SourceGap::OtherRegistry)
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

/// The runner's own options: every token before the executable. A redacted
/// URL token there was an option whose name redaction removed.
fn runner_options(tokens: &[String]) -> impl Iterator<Item = &str> {
    tokens
        .iter()
        .take_while(|token| token.starts_with('-') || *token == REDACTED_URL_TOKEN)
        .map(String::as_str)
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
    names_registry_setting(&name)
}

/// A setting that picks the registry or loads another config file.
fn names_registry_setting(name: &str) -> bool {
    name == "registry"
        || name.ends_with(":registry")
        || name == "userconfig"
        || name == "globalconfig"
}

fn environment_names_registry() -> bool {
    std::env::vars_os().any(|(name, value)| {
        let name = name.to_string_lossy().to_ascii_lowercase();
        let Some(setting) = name.strip_prefix("npm_config_") else {
            return false;
        };
        !value.is_empty() && names_registry_setting(&setting.replace('_', "-"))
    })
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
    if read.is_err() {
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
    let name = raw_name
        .trim()
        .trim_matches(['"', '\''])
        .trim()
        .to_ascii_lowercase();
    if name.contains("${") {
        return false;
    }
    if !names_registry_setting(&name) {
        return true;
    }
    if name.ends_with("config") {
        return false;
    }
    let value = value.trim().trim_matches(['"', '\'']).trim();
    value.trim_end_matches('/') == PUBLIC_REGISTRY
}
