//! The packages a `uv sync` installs from its lockfile.
//!
//! `uv sync` installs the project's own dependencies, the extras it is asked
//! for and the dependency groups it selects, plus everything those reach in
//! `uv.lock`. A lockfile also lists every other extra and group, which this
//! sync never installs. The firewall reviews only the installed set when it can
//! work it out exactly from the command, `pyproject.toml` and `uv.lock`, and
//! keeps reviewing the whole lockfile otherwise: a sync without `--frozen` or
//! `--locked` (uv may re-resolve, so the lock is not yet what it installs), an
//! option it does not model, an environment assignment before `uv`, a lock with
//! no single project root, a requested extra or group the lock does not list, or
//! a file that does not parse.

use std::collections::VecDeque;

use toml::Value as TomlValue;

use super::*;

/// Options that change nothing about which packages are installed.
const NEUTRAL_FLAGS: &[&str] = &[
    "--frozen",
    "--locked",
    "--no-install-project",
    "--no-install-workspace",
    "--no-editable",
    "--inexact",
    "--exact",
    "--offline",
    "--refresh",
    "--compile-bytecode",
    "--no-progress",
    "--no-cache",
    "--native-tls",
    "--no-build-isolation",
    "--no-sources",
    "--check",
    "--dry-run",
    "--active",
    "--no-config",
    "--quiet",
    "--verbose",
    "-q",
    "-qq",
    "-v",
    "-vv",
];

/// Value-taking options that change nothing about which packages are installed.
const NEUTRAL_VALUE_FLAGS: &[&str] = &[
    "--python",
    "-p",
    "--python-platform",
    "--color",
    "--cache-dir",
    "--link-mode",
    "--resolution",
    "--prerelease",
    "--exclude-newer",
    "--keyring-provider",
    "--reinstall-package",
    "--refresh-package",
    "--no-binary-package",
    "--no-build-package",
    "--output-format",
];

/// `UV_*` settings that change nothing about which packages are installed.
/// Any other `UV_*` variable (`UV_PROJECT`, `UV_CONFIG_FILE`, `UV_NO_DEV`, a
/// future selection setting) keeps the whole lock in review.
const NEUTRAL_UV_ENV: &[&str] = &[
    "UV_CACHE_DIR",
    "UV_COMPILE_BYTECODE",
    "UV_CONCURRENT_BUILDS",
    "UV_CONCURRENT_DOWNLOADS",
    "UV_CONCURRENT_INSTALLS",
    "UV_FROZEN",
    "UV_HTTP_TIMEOUT",
    "UV_LINK_MODE",
    "UV_LOCKED",
    "UV_NATIVE_TLS",
    "UV_NO_CACHE",
    "UV_NO_PROGRESS",
    "UV_OFFLINE",
    "UV_PROJECT_ENVIRONMENT",
    "UV_PYTHON",
    "UV_PYTHON_DOWNLOADS",
    "UV_PYTHON_INSTALL_DIR",
    "UV_PYTHON_PREFERENCE",
    "UV_TOOL_DIR",
];

/// Whether the environment the sync runs in leaves package selection to the
/// command line.
pub(super) fn uv_environment_is_neutral<I>(vars: I) -> bool
where
    I: IntoIterator<Item = (String, String)>,
{
    vars.into_iter().all(|(name, value)| {
        !name.to_ascii_uppercase().starts_with("UV_")
            || value.is_empty()
            || NEUTRAL_UV_ENV.contains(&name.to_ascii_uppercase().as_str())
    })
}

#[derive(Debug, Default)]
struct Selection {
    extras: BTreeSet<String>,
    all_extras: bool,
    groups: BTreeSet<String>,
    no_groups: BTreeSet<String>,
    all_groups: bool,
    only: bool,
    no_dev: bool,
    no_default_groups: bool,
    lock_bound: bool,
}

/// PEP 503 name normalization: lowercase, with runs of `-`, `_` and `.` as `-`.
pub(super) fn normalize_python_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut separator = false;
    for ch in name.trim().chars() {
        if matches!(ch, '-' | '_' | '.') {
            separator = true;
            continue;
        }
        if separator && !out.is_empty() {
            out.push('-');
        }
        separator = false;
        out.extend(ch.to_lowercase());
    }
    out
}

fn push_values(target: &mut BTreeSet<String>, value: &str) {
    target.extend(
        value
            .split(',')
            .map(normalize_python_name)
            .filter(|item| !item.is_empty()),
    );
}

/// Reads the selection flags after `uv sync`. `None` when the command is not a
/// plain `uv sync` or uses an option this model does not cover.
fn parse_selection(tokens: &[String]) -> Option<Selection> {
    let sync_index = tokens.iter().position(|token| token == "sync")?;
    let program = tokens.get(..sync_index)?;
    let uv_at = program.iter().position(|token| {
        let name = token.rsplit('/').next().unwrap_or(token);
        name == "uv" || name == "uv.exe"
    })?;
    if uv_at != 0 || program.len() != 1 {
        return None;
    }
    // A shell expansion can turn one token into several flags (`--python $ARGS`
    // holding `3.12 --all-extras`), so any token that may expand is unmodelled.
    if tokens
        .iter()
        .any(|token| token.contains(['$', '`', '*', '?', '[', '{', '~', '(', '<', '>']))
    {
        return None;
    }
    let mut selection = Selection::default();
    let mut index = sync_index + 1;
    while index < tokens.len() {
        let token = tokens[index].as_str();
        let (flag, inline) = match token.split_once('=') {
            Some((flag, value)) if flag.starts_with("--") => (flag, Some(value.to_owned())),
            _ => (token, None),
        };
        let takes_value = matches!(flag, "--extra" | "--group" | "--only-group" | "--no-group")
            || NEUTRAL_VALUE_FLAGS.contains(&flag);
        let value = if takes_value {
            match inline {
                Some(value) => Some(value),
                None => {
                    index += 1;
                    Some(tokens.get(index)?.clone())
                }
            }
        } else if inline.is_some() {
            return None;
        } else {
            None
        };
        match flag {
            "--extra" => push_values(&mut selection.extras, value.as_deref()?),
            "--all-extras" => selection.all_extras = true,
            "--group" => push_values(&mut selection.groups, value.as_deref()?),
            "--only-group" => {
                selection.only = true;
                push_values(&mut selection.groups, value.as_deref()?);
            }
            "--no-group" => push_values(&mut selection.no_groups, value.as_deref()?),
            "--all-groups" => selection.all_groups = true,
            "--no-dev" => selection.no_dev = true,
            "--only-dev" => {
                selection.only = true;
                selection.groups.insert("dev".to_owned());
            }
            "--no-default-groups" => selection.no_default_groups = true,
            "--dev" => {
                selection.groups.insert("dev".to_owned());
            }
            "--frozen" | "--locked" => selection.lock_bound = true,
            _ if NEUTRAL_FLAGS.contains(&flag) || NEUTRAL_VALUE_FLAGS.contains(&flag) => {}
            _ => return None,
        }
        index += 1;
    }
    selection.lock_bound.then_some(selection)
}

/// `[tool.uv] default-groups`: `None` for `"all"`, the listed groups, or `dev`.
fn default_groups(pyproject: Option<&TomlValue>) -> Option<Option<BTreeSet<String>>> {
    let setting = pyproject
        .and_then(|value| value.get("tool"))
        .and_then(|tool| tool.get("uv"))
        .and_then(|uv| uv.get("default-groups"));
    match setting {
        None => Some(Some(BTreeSet::from(["dev".to_owned()]))),
        Some(TomlValue::String(text)) if text == "all" => Some(None),
        Some(TomlValue::Array(items)) => {
            let mut groups = BTreeSet::new();
            for item in items {
                groups.insert(normalize_python_name(item.as_str()?));
            }
            Some(Some(groups))
        }
        Some(_) => None,
    }
}

fn table_keys(value: Option<&TomlValue>) -> BTreeSet<String> {
    value
        .and_then(TomlValue::as_table)
        .map(|table| table.keys().map(|key| normalize_python_name(key)).collect())
        .unwrap_or_default()
}

fn named_entries<'a>(table: Option<&'a TomlValue>, name: &str) -> Option<&'a Vec<TomlValue>> {
    table?
        .as_table()?
        .iter()
        .find(|(key, _)| normalize_python_name(key) == name)?
        .1
        .as_array()
}

/// The normalized names of every package `uv sync` installs, the project
/// itself included. `None` means "review the whole lockfile".
pub(super) fn uv_sync_install_set(
    tokens: &[String],
    pyproject_text: Option<&str>,
    lock_text: &str,
) -> Option<BTreeSet<String>> {
    let selection = parse_selection(tokens)?;
    let pyproject = match pyproject_text {
        Some(text) => Some(text.parse::<toml::Table>().ok().map(TomlValue::Table)?),
        None => None,
    };
    let lock = lock_text.parse::<toml::Table>().ok()?;
    let packages = lock.get("package")?.as_array()?;
    let mut roots = packages.iter().filter(|package| {
        package
            .get("source")
            .and_then(TomlValue::as_table)
            .is_some_and(|source| {
                ["editable", "virtual"]
                    .iter()
                    .any(|kind| source.get(*kind).and_then(TomlValue::as_str) == Some("."))
            })
    });
    let root = roots.next()?;
    if roots.next().is_some() {
        return None;
    }
    let root_name = normalize_python_name(root.get("name")?.as_str()?);

    let lock_extras = table_keys(root.get("optional-dependencies"));
    let lock_groups = table_keys(root.get("dev-dependencies"));
    let extras = if selection.all_extras {
        lock_extras.clone()
    } else {
        if !selection.extras.is_subset(&lock_extras) {
            return None;
        }
        selection.extras.clone()
    };
    let mut groups = if selection.all_groups {
        lock_groups.clone()
    } else {
        selection.groups.clone()
    };
    if !selection.only && !selection.all_groups && !selection.no_default_groups {
        match default_groups(pyproject.as_ref())? {
            None => groups.extend(lock_groups.iter().cloned()),
            Some(defaults) => groups.extend(
                defaults
                    .into_iter()
                    .filter(|group| lock_groups.contains(group)),
            ),
        }
    }
    if selection.no_dev {
        groups.remove("dev");
    }
    for group in &selection.no_groups {
        groups.remove(group);
    }
    if !groups.is_subset(&lock_groups) {
        return None;
    }

    let mut queue: VecDeque<&TomlValue> = VecDeque::new();
    if !selection.only {
        queue.extend(
            root.get("dependencies")
                .and_then(TomlValue::as_array)?
                .iter(),
        );
        for extra in &extras {
            queue.extend(named_entries(root.get("optional-dependencies"), extra)?.iter());
        }
    }
    for group in &groups {
        queue.extend(named_entries(root.get("dev-dependencies"), group)?.iter());
    }

    // `installed` is what gets reviewed; `walked` is whose dependencies have
    // been queued. The project's own dependencies are queued above unless an
    // `--only-*` option leaves them out, in which case a group that names the
    // project itself still pulls them in.
    let mut installed = BTreeSet::from([root_name.clone()]);
    let mut walked: BTreeSet<String> = BTreeSet::new();
    if !selection.only {
        walked.insert(root_name);
    }
    let mut visited_extras: BTreeSet<(String, String)> = BTreeSet::new();
    while let Some(entry) = queue.pop_front() {
        let name = normalize_python_name(entry.get("name")?.as_str()?);
        let requested_extras: Vec<String> = match entry.get("extra") {
            None => Vec::new(),
            Some(value) => value
                .as_array()?
                .iter()
                .map(|item| item.as_str().map(normalize_python_name))
                .collect::<Option<_>>()?,
        };
        installed.insert(name.clone());
        let first_visit = walked.insert(name.clone());
        let matching: Vec<&TomlValue> = packages
            .iter()
            .filter(|package| {
                package
                    .get("name")
                    .and_then(TomlValue::as_str)
                    .is_some_and(|candidate| normalize_python_name(candidate) == name)
            })
            .collect();
        if matching.is_empty() {
            return None;
        }
        // A lock can list several versions of one name; uv may install any of
        // them, so every version's dependencies and requested extras count.
        let new_extras: Vec<&String> = requested_extras
            .iter()
            .filter(|extra| visited_extras.insert((name.clone(), (*extra).clone())))
            .collect();
        for package in matching {
            if first_visit {
                if let Some(dependencies) = package.get("dependencies") {
                    queue.extend(dependencies.as_array()?.iter());
                }
            }
            for extra in &new_extras {
                if let Some(entries) = named_entries(package.get("optional-dependencies"), extra) {
                    queue.extend(entries.iter());
                }
            }
        }
    }
    Some(installed)
}

/// Every normalized package name a `uv.lock` lists.
fn lock_package_names(lock_text: &str) -> Option<BTreeSet<String>> {
    let lock = lock_text.parse::<toml::Table>().ok()?;
    lock.get("package")?
        .as_array()?
        .iter()
        .map(|package| Some(normalize_python_name(package.get("name")?.as_str()?)))
        .collect()
}

/// The names `uv.lock` lists that this `uv sync` does not install. The
/// firewall leaves them out of its direct and transitive review. `None` (and
/// an empty set) means every lockfile package stays in review. A caller that
/// already holds the lock text it reviews passes it as `lock_snapshot`.
pub(super) fn uv_sync_out_of_scope_names(
    deps: &SupplyChainEvalDeps<'_>,
    artifact: &GuardArtifact,
    workspace_dir: Option<&Path>,
    lock_snapshot: Option<&str>,
) -> Option<BTreeSet<String>> {
    let workspace = workspace_dir?;
    // `vars_os` never panics on an undecodable entry; a lossy `UV_` value is
    // still non-empty, so it stays non-neutral unless the name is neutral.
    let environment = std::env::vars_os().map(|(name, value)| {
        (
            name.to_string_lossy().into_owned(),
            value.to_string_lossy().into_owned(),
        )
    });
    if !uv_environment_is_neutral(environment) {
        return None;
    }
    if optional_string(artifact.metadata.get("package_manager")).as_deref() != Some("uv")
        || optional_string(artifact.metadata.get("intent_kind")).as_deref() != Some("sync")
    {
        return None;
    }
    let single_path = |key: &str, file: &str| -> Option<String> {
        let paths = artifact.metadata.get(key)?.as_array()?;
        let [only] = paths.as_slice() else {
            return None;
        };
        let path = only.as_str()?.to_owned();
        (path == file || path.ends_with(&format!("/{file}"))).then_some(path)
    };
    let manifest = single_path("manifest_paths", "pyproject.toml")?;
    let lockfile = single_path("lockfile_paths", "uv.lock")?;
    if manifest.strip_suffix("pyproject.toml") != lockfile.strip_suffix("uv.lock") {
        return None;
    }
    let command = optional_string(artifact.metadata.get("redacted_command"))?;
    let tokens = crate::command_launcher_floors::shlex_split(&command).ok()?;
    let pyproject_text = deps.workspace_io.read_text(workspace, &manifest)?;
    // The audit passes the lock text it reviews, so the scope describes the
    // same snapshot.
    let lock_text = match lock_snapshot {
        Some(text) => text.to_owned(),
        None => deps.workspace_io.read_text(workspace, &lockfile)?,
    };
    let installed = uv_sync_install_set(&tokens, Some(&pyproject_text), &lock_text)?;
    let listed = lock_package_names(&lock_text)?;
    Some(listed.difference(&installed).cloned().collect())
}

/// Whether a review target names a package this sync leaves out.
pub(super) fn target_out_of_scope(
    out_of_scope: &BTreeSet<String>,
    target: &Map<String, Value>,
) -> bool {
    optional_string(target.get("ecosystem")).as_deref() == Some("pypi")
        && ["package_name", "name", "normalized_name"]
            .iter()
            .filter_map(|key| optional_string(target.get(*key)))
            .any(|name| out_of_scope.contains(&normalize_python_name(&name)))
}
