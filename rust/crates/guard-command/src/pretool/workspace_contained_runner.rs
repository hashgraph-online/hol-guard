//! Project tools started through a package runner.
//!
//! `npx <tool>`, `bunx <tool>`, `bun x <tool>` and a manager's `exec`
//! spelling (`npm exec`, `npm x`, `pnpm exec`, `yarn exec`) run the project's
//! own `node_modules/.bin/<tool>` when it is installed there, exactly as
//! `./node_modules/.bin/<tool>` would, and fetch from the registry only when
//! it is not. A runner whose tool is installed where it runs is local work the
//! sandbox bounds; one that could fetch keeps its package review.
//!
//! Where it runs is every directory the runner's own lookup reads: a runner
//! puts each ancestor's `node_modules/.bin` on the path it searches, so in a
//! workspace that hoists its dependencies to the root, `cd packages/web &&
//! npx tsc` starts the very binary the root holds. The search is bounded at
//! the workspace root, so the tool admitted here is always one the workspace
//! itself installed.
//!
//! Where the egress broker judges package downloads for the harness
//! (GSB-T183), `npx`, `bunx` and `bun x` naming a registry package the
//! workspace does not hold are admitted too: the download then happens
//! inside the sandbox, through the broker, which lets it through only on a
//! lockfile pin or a cached verdict and holds or refuses anything else.
use crate::package_intent_common::PackageIntent;
use crate::{CanonicalCommandV1, CommandSegmentV1};
use std::path::Path;

/// Runner options that neither name a package nor allow a fetch.
const RUNNER_OPTIONS: &[&str] = &["--no-install", "--bun"];
/// `npx` options that only decide how a tool that is missing would be
/// fetched: they answer its install prompt in advance, or choose between the
/// cache and the registry. None of them names a package, and only a tool
/// already installed where it runs is admitted here, so none of them changes
/// the program that runs. Bun's runners are not given them.
const NPX_FETCH_OPTIONS: &[&str] = &[
    "--yes",
    "-y",
    "--no",
    "--offline",
    "--prefer-offline",
    "--prefer-online",
];

/// `npx` options that change only what the runner prints.
const NPX_REPORTING_OPTIONS: &[&str] = &["--quiet", "-q", "--silent", "-s"];

/// The options that alone make a runner print about itself and fetch nothing.
const RUNNER_INFORMATION: &[&str] = &["--version", "-v", "--help", "-h"];

/// The arguments after the runner itself, when `segment` is one.
pub(super) fn runner_arguments(segment: &CommandSegmentV1) -> Option<&[String]> {
    match segment.executable.as_deref()? {
        "npx" | "bunx" => Some(&segment.arguments),
        "bun" => match segment.arguments.split_first() {
            Some((verb, rest)) if verb == "x" => Some(rest),
            _ => None,
        },
        manager => super::super::restricted_test_commands::manager_local_bin_arguments(
            manager,
            &segment.arguments,
        ),
    }
}

/// The word naming what the runner in `segment` starts, or `None` when it
/// names nothing or an option Guard does not read comes first.
fn runner_tool<'a>(segment: &CommandSegmentV1, arguments: &'a [String]) -> Option<&'a String> {
    let npx = segment.executable.as_deref() == Some("npx");
    let mut words = arguments.iter();
    loop {
        let argument = words.next()?;
        // `--` ends the runner's own options, so the word after it is the
        // tool however it is spelled.
        if argument == "--" {
            return words.next();
        }
        if RUNNER_OPTIONS.contains(&argument.as_str())
            || npx
                && (NPX_FETCH_OPTIONS.contains(&argument.as_str())
                    || NPX_REPORTING_OPTIONS.contains(&argument.as_str()))
        {
            continue;
        }
        return Some(argument);
    }
}

/// Whether `tool` is a plain name a `node_modules/.bin` could hold.
fn bare_tool(tool: &str) -> bool {
    !tool.starts_with(['.', '-'])
        && tool
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// The tools the runners in `model` start, each a bare name installed in a
/// `node_modules/.bin` the runner reads from the directory it runs in, at or
/// above it and never above `workspace`, or, when `fetches`, a registry
/// package an `npx`, `bunx` or `bun x` fetches through the broker. `None`
/// when there is no
/// runner, or any runner names a version or source, takes an unknown option,
/// or runs where the leading `cd` steps cannot be followed. The caller's shape
/// check still proves every `cd` stays inside `workspace`.
pub(super) fn installed_tools(
    model: &CanonicalCommandV1,
    workspace: &Path,
    fetches: bool,
) -> Option<Vec<String>> {
    let mut directory = workspace.to_path_buf();
    let mut tools = Vec::new();
    for segment in &model.segments {
        // A step that only names a literal starts no runner and moves nowhere.
        if super::status::only_binds(model, segment) {
            continue;
        }
        let executable = segment.executable.as_deref()?;
        if matches!(executable, "cd" | "pushd" | "popd") {
            let [target] = segment.arguments.as_slice() else {
                return None;
            };
            if executable != "cd" || target.starts_with(['~', '-']) || target.contains('$') {
                return None;
            }
            directory = directory.join(target);
            continue;
        }
        let Some(arguments) = runner_arguments(segment) else {
            continue;
        };
        if !segment.environment_names.is_empty() || segment.path_overridden {
            return None;
        }
        let tool = runner_tool(segment, arguments)?;
        let bare = bare_tool(tool);
        let installed = |probe: &Path| {
            std::fs::metadata(probe.join("node_modules").join(".bin").join(tool))
                .is_ok_and(|metadata| metadata.is_file())
        };
        let found = bare && super::cd::first_from(&directory, workspace, installed).is_some();
        if !found
            && (!fetches
                || !fetching_runner(segment)
                || !registry_package(tool)
                || directory.ancestors().any(registry_config))
        {
            return None;
        }
        tools.push(tool.clone());
    }
    (!tools.is_empty()).then_some(tools)
}

/// The registry settings files npm, npx and bun read beside a project. One
/// in the run directory or any directory above it, inside the workspace or
/// not, can point the fetch at another registry than the one the broker
/// judges: npm reads the one at the project root, which can sit above the
/// directory Guard treats as the workspace. The sandbox may hide the file
/// from the run, so such a fetch keeps its review.
const PROJECT_REGISTRY_CONFIG: [&str; 2] = [".npmrc", "bunfig.toml"];
/// The same settings as the user's own files in the home folder.
const USER_REGISTRY_CONFIG: [&str; 3] = [".npmrc", ".bunfig.toml", ".config/bunfig.toml"];

fn registry_config(directory: &Path) -> bool {
    PROJECT_REGISTRY_CONFIG
        .iter()
        .any(|name| std::fs::symlink_metadata(directory.join(name)).is_ok())
}

/// Whether no user registry settings file is present under `home`. An unknown
/// home reads as present, so the fetch keeps its review.
pub(in crate::pretool) fn user_registry_config_absent(home: Option<&str>) -> bool {
    home.is_some_and(|home| {
        USER_REGISTRY_CONFIG.iter().all(|name| {
            std::fs::symlink_metadata(Path::new(home).join(name))
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        })
    })
}

/// Whether `segment` is a runner that downloads a tool it cannot find:
/// `npx`, `bunx` or `bun x`, not a manager's `exec`, which never fetches.
fn fetching_runner(segment: &CommandSegmentV1) -> bool {
    match segment.executable.as_deref() {
        Some("npx" | "bunx") => true,
        Some("bun") => segment.arguments.first().is_some_and(|verb| verb == "x"),
        _ => false,
    }
}

/// Whether `spec` names a package on the registry the runner reads, with an
/// optional version: `name`, `@scope/name`, `name@1.2.3`. A path, URL, git
/// source, alias or tag with any other character is not one.
fn registry_package(spec: &str) -> bool {
    let (scope, rest) = match spec.strip_prefix('@') {
        Some(scoped) => match scoped.split_once('/') {
            Some((scope, rest)) => (Some(scope), rest),
            None => return false,
        },
        None => (None, spec),
    };
    let (name, version) = match rest.split_once('@') {
        Some((name, version)) => (name, Some(version)),
        None => (rest, None),
    };
    let part = |text: &str| {
        !text.is_empty()
            && text.len() <= 214
            && !text.starts_with(['.', '_', '-'])
            && text.chars().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-')
            })
    };
    scope.is_none_or(part)
        && part(name)
        && version.is_none_or(|version| {
            !version.is_empty()
                && version.len() <= 64
                && version
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '^' | '~'))
        })
}

/// Whether the package intent parsed from the command is only these runners
/// starting their tools: an installed one by its bare name, or a registry
/// package the broker judges, as it was spelled.
pub(super) fn intent_only_runs(intent: &PackageIntent, tools: &[String]) -> bool {
    intent.intent_kind == "execute"
        && !intent.targets.is_empty()
        && intent.targets.iter().all(|target| {
            target.source_url.is_none()
                && target.package_name.is_some()
                && tools.contains(&target.raw_spec)
        })
}

/// Whether `command`, which a narrower read-only profile claimed, passes the
/// workspace route's runner gate: every package runner starts an installed
/// project tool, every package-manager step is local work, and nothing
/// installs, executes a one-shot package or syncs a lockfile. `bunx vitest`
/// reaches the workspace sandbox only when vitest is installed.
pub(in crate::pretool) fn runners_admitted(
    command: &str,
    workspace: &Path,
    home: Option<&Path>,
) -> bool {
    let Ok(model) = crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".into(),
        transport: "shell_string".into(),
        extraction_provenance: "pre-tool-generic".into(),
    }) else {
        return false;
    };
    if model.segments.is_empty() {
        return false;
    }
    let tools = installed_tools(&model, workspace, false);
    if tools.is_none() && model.segments.iter().any(|s| runner_arguments(s).is_some()) {
        return false;
    }
    super::package::local_package_work(&model, tools.is_some(), workspace)
        && crate::package_intent_parser::parse_package_intent(
            command,
            Some(workspace),
            home,
            None,
            None,
        )
        .is_none_or(|intent| {
            tools
                .as_deref()
                .is_some_and(|tools| intent_only_runs(&intent, tools))
        })
}

/// What a runner that a package `PATH` shim intercepted would fetch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ShimFetch {
    /// A plain registry package the broker can judge by name and version.
    Registry(String),
    /// A fetch the broker cannot judge: a registry settings file beside the
    /// project, above it or in the home folder can point it elsewhere, or the
    /// runner names a path, URL, Git source or an option Guard does not read.
    Unjudged,
}

/// What `npx`, `bunx` or `bun x` in `command` would fetch from `cwd`. `None`
/// when it is not such a runner, only prints its own help or version, or
/// starts a tool that a `node_modules/.bin` the runner reads at or above
/// `cwd` holds; the shim's own rules then stand alone. The hook route keeps its review for
/// everything that is `Unjudged` here, so the shim asks too.
pub(in crate::pretool) fn shim_registry_fetch(
    command: &[String],
    cwd: &Path,
    home: Option<&str>,
) -> Option<ShimFetch> {
    let named = by_launcher_name(command);
    let command = named.as_deref().unwrap_or(command);
    let quoted: Vec<String> = command
        .iter()
        .map(|word| format!("'{}'", word.replace('\'', r"'\''")))
        .collect();
    let model = crate::parse_command(&crate::CommandModelRequestV1 {
        command: quoted.join(" "),
        dialect: "posix".into(),
        transport: "shell_string".into(),
        extraction_provenance: "pre-tool-generic".into(),
    })
    .ok();
    let Some([segment]) = model.as_ref().map(|model| model.segments.as_slice()) else {
        return names_fetching_runner(command).then_some(ShimFetch::Unjudged);
    };
    if !fetching_runner(segment) {
        return names_fetching_runner(command).then_some(ShimFetch::Unjudged);
    }
    let arguments = runner_arguments(segment)?;
    if arguments.is_empty()
        || matches!(arguments, [only] if RUNNER_INFORMATION.contains(&only.as_str()))
    {
        return None;
    }
    let Some(tool) = runner_tool(segment, arguments) else {
        return Some(ShimFetch::Unjudged);
    };
    let npx = segment.executable.as_deref() == Some("npx");
    let installed = bare_tool(tool)
        && !(npx && npx_settings_redirect(cwd, home))
        && cwd.ancestors().any(|directory| {
            runnable(&directory.join("node_modules").join(".bin").join(tool))
                && !(npx && inside_an_npm_workspace(directory))
        });
    if installed {
        return None;
    }
    let judged = registry_package(tool)
        && user_registry_config_absent(home)
        && !cwd.ancestors().any(registry_config);
    Some(if judged {
        ShimFetch::Registry(tool.clone())
    } else {
        ShimFetch::Unjudged
    })
}

/// `command` with a Windows launcher path such as `C:\nodejs\npx.CMD` written
/// as the name a person types, so both spellings get one answer.
fn by_launcher_name(command: &[String]) -> Option<Vec<String>> {
    let program = command.first()?;
    let name = crate::package_intent_common::command_name(program);
    if !matches!(name.as_str(), "npx" | "bunx" | "bun") || *program == name {
        return None;
    }
    let mut named = command.to_vec();
    named[0] = name;
    Some(named)
}

/// Whether the words themselves name a fetching runner, for a command the
/// parser did not read as one.
fn names_fetching_runner(command: &[String]) -> bool {
    let Some((program, rest)) = command.split_first() else {
        return false;
    };
    match program.as_str() {
        "npx" | "bunx" => true,
        // Bun reads options before its verb, some with a value of their own.
        "bun" => match rest.first() {
            Some(first) if first.starts_with('-') => rest.iter().any(|word| word == "x"),
            first => first.is_some_and(|verb| verb == "x"),
        },
        _ => false,
    }
}

/// Whether a runner would start `path`: a regular file it may execute. Bun
/// downloads the tool when the file is not executable.
fn runnable(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|metadata| metadata.is_file() && executable(&metadata))
}

#[cfg(unix)]
fn executable(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn executable(_metadata: &std::fs::Metadata) -> bool {
    true
}

/// npm settings that make `npx <tool>` fetch although `<tool>` is installed:
/// another package or script to run, the global folder to look in, or a
/// further settings file that can hold any of these.
const NPX_REDIRECT_SETTINGS: [&str; 6] = [
    "package",
    "call",
    "global",
    "location",
    "userconfig",
    "globalconfig",
];
/// A settings or manifest file above this size is not read.
const MAX_SETTINGS_BYTES: u64 = 256 * 1024;

/// The text of `path`: `Ok(None)` when it does not exist, `Err` when it
/// cannot be read in full.
fn small_text(path: &Path) -> Result<Option<String>, ()> {
    match std::fs::metadata(path) {
        Ok(metadata) if metadata.is_file() && metadata.len() <= MAX_SETTINGS_BYTES => {
            std::fs::read_to_string(path).map(Some).map_err(|_| ())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        _ => Err(()),
    }
}

/// Whether one settings line sets, or may set, one of
/// [`NPX_REDIRECT_SETTINGS`]. npm unescapes a quoted key, fills in variables
/// and drops a trailing comment, so a key with any of those is not trusted.
/// Another settings file named here is not read, so it counts too.
fn npx_redirect_line(line: &str) -> bool {
    let line = line.trim();
    if line.starts_with([';', '#']) {
        return false;
    }
    let key = line.split('=').next().unwrap_or_default().trim();
    let name = key.trim_matches(['"', '\'']).trim_end_matches("[]").trim();
    key.contains(['\\', '$', ';', '#']) || NPX_REDIRECT_SETTINGS.contains(&name)
}

/// Whether an npm settings file at or above `cwd` or in the home folder sets
/// one of [`NPX_REDIRECT_SETTINGS`], or cannot be read.
fn npx_settings_redirect(cwd: &Path, home: Option<&str>) -> bool {
    cwd.ancestors().chain(home.map(Path::new)).any(|directory| {
        match small_text(&directory.join(".npmrc")) {
            Ok(None) => false,
            Ok(Some(text)) => text.split(['\n', '\r']).any(npx_redirect_line),
            Err(()) => true,
        }
    })
}

/// Whether a manifest above `directory` declares npm workspaces. `npx` then
/// looks for the tool from that folder, not in the member's own modules.
fn inside_an_npm_workspace(directory: &Path) -> bool {
    directory
        .ancestors()
        .skip(1)
        .any(|above| match small_text(&above.join("package.json")) {
            Ok(text) => {
                text.is_some_and(|text| text.contains("workspaces") || text.contains("\\u"))
            }
            Err(()) => true,
        })
}
