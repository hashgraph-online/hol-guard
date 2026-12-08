//! Package-manager script routes, resolved the way the protected sinks
//! resolve them.
//!
//! `npm|pnpm|bun run <lint|typecheck|build>` and `npm|pnpm test` only name a
//! script. The node-tool sink (`restricted_node_tool.py`) and the package-test
//! sink (`restricted_package_test.py`) read the nearest `package.json` and run
//! only a narrow set of script bodies. A narrow receipt for any other body
//! makes the sink refuse a benign command. Such a script stays an untrusted
//! package script: it keeps the generic route, which is the workspace sandbox
//! where that applies and an approval prompt otherwise.
//!
//! The build sink also refuses a `vite build` whose `--outDir` names anything
//! but a conventional build directory, so a direct `vite build` or a build
//! script keeps the narrow receipt only for an output directory it accepts.

use crate::contained_package_test::lifecycle;
#[cfg(unix)]
use crate::contained_runner::pkg_json::{object_of, read_json_with_integrity};
use crate::sfrs_shlex::{split_with, PLAIN_LEXER};
use crate::CanonicalCommandV1;
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use super::super::contained_wrapper::contained_core_in;
use super::super::contained_wrapper::{contained_core, package_dir};
use super::super::contained_wrapper::{project_root, ProjectRoots};
#[cfg(unix)]
use super::super::executable_basename;
use super::super::PathContext;

#[path = "bun_package_entry.rs"]
mod bun_package_entry;

const PACKAGE_TEST: &str = "native_package_test_readonly_containment_required";
const NODE_TOOL: &str = "native_node_tool_readonly_containment_required";
const NODE_BUILD: &str = "native_node_build_output_containment_required";
const GIT: &str = "native_git_readonly_containment_required";
#[cfg(not(unix))]
const VITEST: &str = "native_vitest_readonly_containment_required";

/// `readonly_test_reason` for the command or its verified wrapper core, with
/// package-manager script routes kept only when the sink can run the script.
pub(in crate::pretool) fn contained_test_reason(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<&'static str> {
    // `bun node_modules/<package>/<entry>` is the run `node` names.
    let spelled = bun_package_entry::node_spelling(model);
    let model = spelled.as_ref().unwrap_or(model);
    // The Windows sink resolves a leading `cd ../<dir>` from the session
    // directory and runs the rest from the directory it reaches, so the climb
    // is read as the absolute `cd` it stands for, as the workspace route does
    // on macOS and Linux. The projection proves the climb and then holds the
    // absolute spelling to the proof every absolute `cd` faces.
    #[cfg(windows)]
    if let Some(projected) =
        crate::pretool::workspace_contained::climb_cd::as_absolute_climb(model, context)
    {
        return contained_test_reason(&projected.model, context);
    }
    if let Some(reason) = super::readonly_test_reason(model, context.cwd.map(Path::new)) {
        return resolved(model, reason, context.cwd.map(PathBuf::from), context);
    }
    if cfg!(windows) {
        if let Some(reason) = super::windows_script_reason(model, context) {
            return Some(reason);
        }
        // A heredoc the workspace sandbox runs takes that route, as it does on
        // macOS and Linux; the read-only evaluation route is kept for one the
        // workspace planner does not read.
        if !windows_workspace_heredoc(model, context) {
            if let Some(reason) = python_heredoc_reason(model, context) {
                return Some(reason);
            }
        }
    } else if !crate::pretool::in_process_scope::active()
        && !crate::pretool::workspace_sandbox_available()
    {
        // Without the workspace sandbox (a container whose filesystem cannot
        // host an overlay, for one) a heredoc has no workspace route at all,
        // so it takes the read-only evaluation route its `python -c` spelling
        // takes, as one the Windows planner does not read does.
        if let Some(reason) = python_heredoc_reason(model, context) {
            return Some(reason);
        }
    }
    let Some(core) = contained_core(model, context) else {
        // A `cd` into a project that carries a manifest and no repository
        // roots the read-only package-test sandbox, and nothing else.
        return package_test_in_project(model, context);
    };
    // The core runs in its own directory, so the reading that depends on it
    // and the receipt that records it are given the same answer.
    let cwd = core_cwd(model, context);
    #[cfg(not(unix))]
    if let Some(launched) = launched_core(&core, context) {
        // The sink drops the same launcher before it runs the core, so the
        // core is the command after it, read with that command's own route.
        let reason = super::readonly_test_reason(&launched, cwd.as_deref())
            .filter(|reason| *reason == VITEST)?;
        return resolved(&launched, reason, cwd, context);
    }
    let reason =
        super::readonly_test_reason(&core, cwd.as_deref()).filter(|reason| *reason != GIT)?;
    resolved(&core, reason, cwd, context)
}

/// The core a home passthrough launcher (`~/.local/bin/run-queued -- <run>`)
/// stands for: the run after it, parsed as itself. Windows only, where the
/// sink peel drops the launcher; any other script stays the program.
#[cfg(not(unix))]
fn launched_core(
    core: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<CanonicalCommandV1> {
    let [segment] = core.segments.as_slice() else {
        return None;
    };
    let mut words = segment.tokens.clone();
    if words.last().is_some_and(|word| word == "2>&1") {
        words.pop();
    }
    let rest = crate::passthrough_launcher::wrapped(&words, context.home_dir)?;
    let launched = crate::parse_command(&crate::CommandModelRequestV1 {
        command: crate::python_heredoc_eval::posix_command(&rest),
        dialect: core.dialect.clone(),
        transport: core.transport.clone(),
        extraction_provenance: core.extraction_provenance.clone(),
    })
    .ok()?;
    (launched.confidence == "exact" && launched.segments.len() == 1).then_some(launched)
}

/// Whether the Windows workspace planner reads the command as a Python
/// heredoc run.
fn windows_workspace_heredoc(model: &CanonicalCommandV1, context: PathContext<'_>) -> bool {
    let Some(cwd) = context.cwd else {
        return false;
    };
    crate::python_heredoc_eval::python_heredoc_argv(&model.normalized_text).is_some()
        && crate::pretool::windows_workspace::split(
            &model.normalized_text,
            Path::new(cwd),
            context.home_dir,
        )
        .is_some()
}

/// A single Python program fed on a heredoc runs what `python -c` runs with
/// the same source, so it takes that run's evaluation route.
pub(in crate::pretool) fn python_heredoc_reason(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<&'static str> {
    if model.dialect != "posix" {
        return None;
    }
    let argv = crate::python_heredoc_eval::python_heredoc_argv(&model.normalized_text)?;
    let inline = crate::parse_command(&crate::CommandModelRequestV1 {
        command: crate::python_heredoc_eval::posix_command(&argv),
        dialect: model.dialect.clone(),
        transport: model.transport.clone(),
        extraction_provenance: model.extraction_provenance.clone(),
    })
    .ok()?;
    // The inline command is never itself a heredoc, so this reads it once.
    contained_test_reason(&inline, context)
        .filter(|reason| *reason == "native_python_eval_readonly_containment_required")
}

/// The command and directory [`contained_test_reason`] read a pytest run
/// from: the command itself in the session directory, or its verified wrapper
/// core in the directory that core runs in.
pub(in crate::pretool) fn pytest_core(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<(CanonicalCommandV1, Option<PathBuf>)> {
    if super::readonly_test_reason(model, context.cwd.map(Path::new)).is_some() {
        return Some((model.clone(), context.cwd.map(PathBuf::from)));
    }
    let core = contained_core(model, context)?;
    Some((core, core_cwd(model, context)))
}

/// The package-test route's own reading of a `cd` target that no repository
/// roots: a project with a manifest roots that sandbox, and the answer is
/// kept only when the run is in fact the package `test` script. Every other
/// route still needs a repository, so a plain neighbouring directory does not
/// become a place to run a build or a tool.
#[cfg(unix)]
fn package_test_in_project(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<&'static str> {
    let core = contained_core_in(model, context, ProjectRoots::RepositoryOrPackage)?;
    let cwd = core_cwd(model, context);
    let reason = super::readonly_test_reason(&core, cwd.as_deref())?;
    if reason != PACKAGE_TEST {
        return None;
    }
    resolved(&core, reason, cwd, context)
}

/// Windows has no package-test containment route, so there is nothing to root.
#[cfg(not(unix))]
fn package_test_in_project(
    _model: &CanonicalCommandV1,
    _context: PathContext<'_>,
) -> Option<&'static str> {
    None
}

/// The directory the wrapper core runs in: a projected `--cwd`, a verified
/// leading `cd`, or the session directory.
fn core_cwd(model: &CanonicalCommandV1, context: PathContext<'_>) -> Option<PathBuf> {
    if let Some(projected) = package_dir::as_cd_list(model, context) {
        return core_cwd(&projected.model, context);
    }
    if model.segments.first()?.executable.as_deref() == Some("cd") {
        return super::super::segment_proof::verified_cwd_compound_context(model, context)
            .map(PathBuf::from);
    }
    context.cwd.map(PathBuf::from)
}

/// Windows runs the direct Vite build, the direct read-only tool sinks and the
/// package scripts that name one of them, which stage a flat npm or Yarn
/// classic `node_modules` from the run directory up to the session root. A
/// script is read from the nearest manifest as the sink reads it, and is kept
/// only when the tool it spells is one of those direct runs. A pnpm store or a
/// Plug'n'Play install keeps the review prompt. Other routes are unchanged.
#[cfg(not(unix))]
fn resolved(
    model: &CanonicalCommandV1,
    reason: &'static str,
    cwd: Option<PathBuf>,
    context: PathContext<'_>,
) -> Option<&'static str> {
    if reason == VITEST {
        return staged_runner(model, cwd, context).then_some(reason);
    }
    if reason == PACKAGE_TEST {
        return staged_package_test(model, cwd, context).then_some(reason);
    }
    if reason != NODE_BUILD && reason != NODE_TOOL {
        return Some(reason);
    }
    let segment = model.segments.first()?;
    let arguments = segment.arguments.as_slice();
    // The same name the build classification reads, so `npm.exe run build`
    // is the package script `npm run build` is.
    let manager = crate::program_basename(segment.executable.as_deref()?);
    // A manager's `exec` spelling runs a local bin, not a script body.
    let local_run = super::manager_local_bin_arguments(manager, arguments).is_some();
    let session = std::fs::canonicalize(context.cwd?).ok()?;
    let directory = std::fs::canonicalize(cwd?).ok()?;
    if !directory.starts_with(&session) {
        return None;
    }
    if matches!(manager, "npm" | "pnpm" | "bun" | "yarn") && !local_run {
        let (task, tail) = super::manager_script_task(manager, arguments)?;
        let scripts = crate::windows_script_ops::nearest_scripts(&directory, &session)?;
        return tool_script(&scripts, task, tail, &directory, &session);
    }
    // `npx --no-install` and `bunx --cwd DIR` name the tool behind the
    // runner's own options; the sink peels the same options, so the tool and
    // the directory it starts in are read past them here too.
    let (named, arguments) = if matches!(manager, "npx" | "bunx") {
        crate::contained_node_tool::runner_options_peeled(manager, arguments, Some(&directory))
    } else {
        (None, arguments)
    };
    let directory = match named {
        Some(named) => std::fs::canonicalize(directory.join(named))
            .ok()
            .filter(|named| named.is_dir() && named.starts_with(&session))?,
        None => directory,
    };
    let entries: &[&str] = if reason == NODE_BUILD {
        if !build_output_allowed(arguments, Some((&directory, &session))) {
            return None;
        }
        &["vite/bin/vite.js"]
    } else {
        staged_tool_entries(manager, arguments)?
    };
    staged_install(&directory, &session, entries).then_some(reason)
}

/// Whether a package manager's own test script spells a run the Windows sinks
/// stage: the manifest's `test` body read as the sink reads it, then gated as
/// the Node test, runner or read-only tool call it is.
#[cfg(not(unix))]
fn staged_package_test(
    model: &CanonicalCommandV1,
    cwd: Option<PathBuf>,
    context: PathContext<'_>,
) -> bool {
    let Some(segment) = model.segments.first() else {
        return false;
    };
    let Some(executable) = segment.executable.as_deref() else {
        return false;
    };
    let manager = crate::program_basename(executable);
    let arguments = segment.arguments.as_slice();
    if !matches!(manager, "npm" | "pnpm" | "bun" | "yarn")
        // `bun test` is Bun's own runner, never the package `test` script.
        || (manager == "bun" && arguments.first().is_some_and(|word| word == "test"))
    {
        return false;
    }
    let (Some(session), Some(directory)) = (
        context
            .cwd
            .and_then(|path| std::fs::canonicalize(path).ok()),
        cwd.and_then(|path| std::fs::canonicalize(path).ok()),
    ) else {
        return false;
    };
    if !directory.starts_with(&session) {
        return false;
    }
    let Some(scripts) = crate::windows_script_ops::nearest_scripts(&directory, &session) else {
        return false;
    };
    let Ok(tokens) =
        crate::contained_package_test::script_tokens(manager, arguments, Some(&scripts))
    else {
        return false;
    };
    let Some((runner, rest)) = tokens.split_first() else {
        return false;
    };
    if matches!(
        crate::contained_argv::program_name(runner),
        "node" | "nodejs"
    ) && rest.first().is_some_and(|flag| flag == "--test")
    {
        // The test files load the project's modules, so a layout the sink
        // cannot stage (pnpm, linked packages, Plug'n'Play) keeps its review
        // as every tool does.
        return stageable_layout(&directory, &session);
    }
    // A read-only tool body is gated as that tool, installed where the sink
    // stages it from.
    if let Some((_, entries, _)) = crate::contained_node_tool::supported_tool(runner, rest) {
        return staged_install(&directory, &session, entries);
    }
    staged_runner_argv(&tokens, &directory, &session)
}

/// Whether a Node test runner call is one the Windows sink plans: the
/// runner's own spelling, `npx`, a manager's `exec` spelling or Node started
/// on the runner's entry, run inside the session from a flat install the
/// snapshot can stage. Bun is planned only when handed an installed runner
/// entry; any other Bun run and a package script have no Windows plan, so they
/// keep the review prompt.
#[cfg(not(unix))]
fn staged_runner(
    model: &CanonicalCommandV1,
    cwd: Option<PathBuf>,
    context: PathContext<'_>,
) -> bool {
    let Some(segment) = model.segments.first() else {
        return false;
    };
    let Some(executable) = segment.executable.as_deref() else {
        return false;
    };
    let argv: Vec<String> = std::iter::once(executable.to_owned())
        .chain(segment.arguments.iter().cloned())
        .collect();
    let (Some(session), Some(directory)) = (
        context
            .cwd
            .and_then(|path| std::fs::canonicalize(path).ok()),
        cwd.as_ref()
            .and_then(|path| std::fs::canonicalize(path).ok()),
    ) else {
        return false;
    };
    let Some(session) = staged_session(session, &directory, cwd.as_deref(), context) else {
        return false;
    };
    staged_runner_argv(&argv, &directory, &session)
}

/// [`staged_runner`] for a call already spelled as words, in canonical
/// directories.
#[cfg(not(unix))]
fn staged_runner_argv(argv: &[String], directory: &Path, session: &Path) -> bool {
    // The sink starts a tsx run as Node importing tsx's loader and asks for
    // that launch again before it runs. With the session's own installed
    // loader it is the `tsx` run the sink planned, so it is read as one.
    let relaunched;
    let argv = match sink_tsx_launch(argv, session) {
        Some(words) => {
            relaunched = words;
            relaunched.as_slice()
        }
        None => argv,
    };
    let Some(executable) = argv.first() else {
        return false;
    };
    // Bun handed an installed runner entry is planned as Node on that entry;
    // any other Bun run has no plan.
    if matches!(crate::program_basename(executable), "bun" | "bunx")
        && !crate::contained_argv::bun_runs_runner_entry(argv)
    {
        return false;
    }
    // A tsx test run starts tsx's own launcher; every other call names the
    // runner's entry.
    let tool = match crate::contained_argv::tsx_test_invocation(argv) {
        Ok(Some(_)) => "tsx",
        Ok(None) => match crate::contained_argv::contained_runner_invocation(argv) {
            Ok((tool, _)) => tool,
            Err(_) => return false,
        },
        Err(_) => return false,
    };
    // The sink takes one runtime option, the heap bound.
    let heap = |argument: &String| {
        argument
            .strip_prefix("--max-old-space-size=")
            .is_some_and(|size| {
                !size.is_empty() && size.len() <= 6 && size.bytes().all(|b| b.is_ascii_digit())
            })
    };
    match crate::contained_argv::node_runtime_args(argv) {
        Ok(runtime) if runtime.len() <= 1 && runtime.iter().all(heap) => {}
        _ => return false,
    }
    let (_, entries) = crate::contained_argv::runner_package_entries(tool);
    directory.starts_with(session) && staged_install(directory, session, entries)
}

/// `node --import file:///<session>/node_modules/tsx/dist/loader.mjs <rest>`,
/// the launch the Windows sink plans for a tsx test run, read back as the
/// `tsx <rest>` call it stands for. Only a `file:` URL to an installed tsx
/// loader inside the session qualifies; any other import is code the run
/// loads ahead of the tests and keeps its review.
#[cfg(not(unix))]
fn sink_tsx_launch(argv: &[String], session: &Path) -> Option<Vec<String>> {
    let [executable, flag, loader, rest @ ..] = argv else {
        return None;
    };
    if !matches!(crate::program_basename(executable), "node" | "nodejs") || flag != "--import" {
        return None;
    }
    let url = url::Url::parse(loader).ok()?;
    if url.scheme() != "file" || url.query().is_some() || url.fragment().is_some() {
        return None;
    }
    let path = std::fs::canonicalize(url.to_file_path().ok()?).ok()?;
    let dist = path.parent()?;
    let package = dist.parent()?;
    let modules = package.parent()?;
    let named = |path: &Path, name: &str| path.file_name().is_some_and(|value| value == name);
    let installed = path.is_file()
        && named(&path, "loader.mjs")
        && named(dist, "dist")
        && named(package, "tsx")
        && named(modules, "node_modules")
        && path.starts_with(session);
    installed.then(|| {
        std::iter::once("tsx".to_owned())
            .chain(rest.iter().cloned())
            .collect()
    })
}

/// The root a staged run copies: the session directory, or the sibling
/// repository a `cd` stepped into. The sink rebases its approved root to that
/// repository (`sibling_project_root`), so a run there is staged from the
/// checkout itself, exactly as from a session started inside it.
#[cfg(not(unix))]
fn staged_session(
    session: PathBuf,
    directory: &Path,
    spelled: Option<&Path>,
    context: PathContext<'_>,
) -> Option<PathBuf> {
    if directory.starts_with(&session) {
        return Some(session);
    }
    let root = project_root(spelled?, context.home_dir?, ProjectRoots::Repository)?;
    let root = std::fs::canonicalize(root).ok()?;
    directory.starts_with(&root).then_some(root)
}

/// The entrypoints a read-only tool run stages, for the invocation forms the
/// classifier admits on Windows: a local bin, `npx`, `bunx`, a manager's
/// `exec` spelling, or Node started on the tool's own entrypoint.
#[cfg(not(unix))]
fn staged_tool_entries(program: &str, arguments: &[String]) -> Option<&'static [&'static str]> {
    let tool = match program {
        "npx" | "bunx" => arguments.first()?.as_str(),
        // Only a manager's bare `exec` spelling is a local-bin run.
        "npm" | "pnpm" | "yarn" => super::manager_local_bin_arguments(program, arguments)?
            .first()?
            .as_str(),
        "node" | "nodejs" => crate::contained_node_tool::entry_tool(arguments.first()?),
        other => other,
    };
    // `vite build` is the build-output route, which stages its entry above.
    if tool == "vite" {
        return None;
    }
    crate::contained_node_tool::node_tool_modes::tool_entries(tool).map(|(_, entries)| entries)
}

/// Whether every `node_modules` from `directory` up to the session is one the
/// Windows sink stages: a real `node_modules` directory with no pnpm markers
/// and no linked package, and no Plug'n'Play loader beside it. This mirrors
/// the sink's own dependency walk, so a layout it would refuse keeps its
/// review here instead of failing at preparation.
#[cfg(not(unix))]
fn stageable_layout(directory: &Path, session: &Path) -> bool {
    let mut current = directory.to_path_buf();
    while current.starts_with(session) {
        if [".pnp.cjs", ".pnp.js"]
            .iter()
            .any(|loader| std::fs::symlink_metadata(current.join(loader)).is_ok())
        {
            return false;
        }
        let location = current.join("node_modules");
        if std::fs::symlink_metadata(&location).is_ok() {
            let Ok(installed) = std::fs::canonicalize(&location) else {
                return false;
            };
            if !installed.is_dir()
                || !installed
                    .file_name()
                    .is_some_and(|name| name.eq_ignore_ascii_case("node_modules"))
                || [".modules.yaml", ".pnpm"]
                    .iter()
                    .any(|marker| std::fs::symlink_metadata(installed.join(marker)).is_ok())
                || links_a_package(&installed)
            {
                return false;
            }
        }
        if current == session || !current.pop() {
            break;
        }
    }
    true
}

/// Whether `modules` holds a linked package, directly or in a scope folder.
/// A folder this cannot read is one the sink cannot copy either.
#[cfg(not(unix))]
fn links_a_package(modules: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(modules) else {
        return true;
    };
    entries.into_iter().any(|entry| {
        let Ok(entry) = entry else {
            return true;
        };
        let Ok(kind) = entry.file_type() else {
            return true;
        };
        kind.is_symlink()
            || kind.is_dir()
                && entry.file_name().to_string_lossy().starts_with('@')
                && links_a_package(&entry.path())
    })
}

/// Whether the nearest install carrying one of `entries` holds that entry in
/// a layout the Windows runner can stage.
#[cfg(not(unix))]
fn staged_install(directory: &Path, session: &Path, entries: &[&str]) -> bool {
    stageable_layout(directory, session)
        && entries.iter().any(|entry| {
            let relative = format!("node_modules/{entry}");
            let modules = nearest(directory, session, &relative).join("node_modules");
            std::fs::canonicalize(modules).is_ok_and(|installed| {
                std::fs::canonicalize(installed.join(entry))
                    .is_ok_and(|file| file.starts_with(&installed) && file.is_file())
            })
        })
}

#[cfg(unix)]
fn resolved(
    model: &CanonicalCommandV1,
    reason: &'static str,
    cwd: Option<PathBuf>,
    context: PathContext<'_>,
) -> Option<&'static str> {
    if !matches!(reason, PACKAGE_TEST | NODE_TOOL | NODE_BUILD) {
        return Some(reason);
    }
    let segment = model.segments.first()?;
    let manager = executable_basename(segment.executable.as_deref()?);
    if !matches!(manager, "npm" | "pnpm" | "bun" | "yarn") {
        return direct_tool(reason, &segment.arguments, cwd, context);
    }
    let arguments = segment.arguments.as_slice();
    let task = super::manager_script_task(manager, arguments);
    let test = reason == PACKAGE_TEST;
    if test && manager == "bun" && arguments.first().is_some_and(|word| word == "test") {
        // `bun test` is Bun's own runner, never the package `test` script.
        return None;
    }
    if !test && task.is_none() {
        // `pnpm exec <tool>` or `bun x <tool>` runs the tool itself, not a
        // script.
        return direct_tool(reason, arguments, cwd, context);
    }
    // Only the package-test sandbox is rooted in a project that carries no
    // repository.
    let roots = if test {
        ProjectRoots::RepositoryOrPackage
    } else {
        ProjectRoots::Repository
    };
    let Some((workspace, directory)) = cwd.and_then(|cwd| locations(&cwd, context, roots)) else {
        // No real directory to read: the sink cannot run it either, and no
        // narrower or broader execution is offered. A conventional name says
        // what the script does on its own; any other name is only as good as
        // the body behind it, so without the manifest it stays a package
        // script and keeps the generic route. A checking name runs read-only
        // whatever the run passes on, and the words it passes have already
        // been read for writes and shell effects, so a tail rides with it. A
        // build's receipt names an output directory instead, and `--outDir`
        // arriving in that tail can only be read against the manifest, so a
        // build with a tail keeps the generic route.
        return (test
            || task.is_some_and(|(task, tail)| match task {
                "lint" | "typecheck" => true,
                "build" => tail.is_empty(),
                _ => false,
            }))
        .then_some(reason);
    };
    let package = nearest(&directory, &workspace, "package.json");
    let (manifest, _) = read_json_with_integrity(&package.join("package.json"), false);
    let scripts = object_of(
        manifest
            .as_ref()
            .and_then(|manifest| manifest.get("scripts")),
    );
    let scripts = scripts?;
    if test {
        // The sink reads the same manifest and runs whatever the body spells,
        // so a test-named entry keeps the package route even when the body is
        // a read-only tool rather than a runner. A body the sink refuses
        // leaves the command on the generic route.
        if !test_script(manager, scripts, arguments) {
            return None;
        }
        // A tool body is gated as that tool, and the tool's own gate includes
        // being installed where the sink looks. Without that check a
        // `test:types` entry holding `tsc --noEmit` would take the package
        // route with no local TypeScript, and the sink would fail the run
        // that the generic route would have put to the user instead.
        if let Some((tool, tool_arguments)) =
            crate::contained_package_test::script_tool_body(manager, arguments, Some(scripts))
        {
            let (_, entries, _) =
                crate::contained_node_tool::supported_tool(&tool, &tool_arguments)?;
            return tool_entry_installed(entries, &directory, &workspace).then_some(PACKAGE_TEST);
        }
        return Some(PACKAGE_TEST);
    }
    let (task, tail) = task?;
    tool_script(scripts, task, tail, &directory, &workspace)
}

#[cfg(unix)]
/// A tool run directly (`vite build`, `npx vite build`, `node
/// node_modules/vite/bin/vite.js build`): a build keeps its receipt only for an
/// output directory the sink accepts. The launcher words before the tool are
/// never `--outDir`, so the whole argument list reads as the tool's.
fn direct_tool(
    reason: &'static str,
    arguments: &[String],
    cwd: Option<PathBuf>,
    context: PathContext<'_>,
) -> Option<&'static str> {
    if reason != NODE_BUILD {
        return Some(reason);
    }
    let found = cwd.and_then(|cwd| locations(&cwd, context, ProjectRoots::Repository));
    let roots = found
        .as_ref()
        .map(|(workspace, directory)| (directory.as_path(), workspace.as_path()));
    build_output_allowed(arguments, roots).then_some(reason)
}

/// `prepare_restricted_node_tool`'s output rule for `vite build`: the last
/// `--outDir <dir>` or `--outDir=<dir>` wins, and an empty one means the
/// default. An explicit directory must pass `validate_build_output_root`
/// without a config: a `dist`, `build` or `out` directory next to the
/// workspace root or a package manifest below it, reached without links or
/// hidden or `node_modules` components, and not a link or a file itself.
/// Without a run directory only the parts that need no filesystem are checked;
/// the sink cannot run there either.
fn build_output_allowed(arguments: &[String], roots: Option<(&Path, &Path)>) -> bool {
    let mut output = None;
    for (index, word) in arguments.iter().enumerate() {
        if let Some(value) = word.strip_prefix("--outDir=") {
            output = Some(value);
        } else if word == "--outDir" {
            let Some(value) = arguments.get(index + 1) else {
                return false;
            };
            output = Some(value.as_str());
        }
    }
    let Some(output) = output.filter(|output| !output.is_empty()) else {
        // No command-line directory: the default `dist`, or the config's
        // literal output. A config that names an output the sink cannot
        // verify must not take the narrow receipt.
        return roots.is_none_or(|(directory, workspace)| {
            crate::vite_output::config_output_is_verifiable(directory, workspace)
        });
    };
    let output = Path::new(output);
    if output
        .components()
        .any(|part| matches!(part, std::path::Component::ParentDir))
        || !output
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| matches!(name, "dist" | "build" | "out"))
    {
        return false;
    }
    let Some((directory, workspace)) = roots else {
        return true;
    };
    // An absolute directory replaces the run directory, and `.` parts drop
    // out as they do in a Python path.
    let output: PathBuf = directory.join(output).components().collect();
    let Some(parent) = output.parent() else {
        return false;
    };
    let is_link = |path: &Path| {
        std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink())
    };
    if is_link(&output) || std::fs::metadata(&output).is_ok_and(|metadata| !metadata.is_dir()) {
        return false;
    }
    if parent == workspace {
        return true;
    }
    let Ok(relative) = parent.strip_prefix(workspace) else {
        return false;
    };
    if !std::fs::metadata(parent.join("package.json")).is_ok_and(|metadata| metadata.is_file()) {
        return false;
    }
    let mut reached = workspace.to_path_buf();
    relative.components().all(|part| {
        let name = part.as_os_str().to_string_lossy();
        reached.push(part);
        !name.starts_with('.') && name != "node_modules" && !is_link(&reached)
    })
}

#[cfg(unix)]
/// The sink's approved root and the canonical run directory, or `None` when
/// either directory does not exist.
fn locations(
    cwd: &Path,
    context: PathContext<'_>,
    roots: ProjectRoots,
) -> Option<(PathBuf, PathBuf)> {
    let session = std::fs::canonicalize(context.cwd?).ok()?;
    let directory = std::fs::canonicalize(cwd).ok()?;
    let workspace = if directory.starts_with(&session) {
        session
    } else {
        project_root(&directory, context.home_dir?, roots)?
    };
    Some((workspace, directory))
}

/// `nearest_project_root`: the closest directory from `directory` up to
/// `workspace` holding `relative`, else `workspace`.
fn nearest(directory: &Path, workspace: &Path, relative: &str) -> PathBuf {
    if !directory.starts_with(workspace) {
        return workspace.to_path_buf();
    }
    let mut directory = directory.to_path_buf();
    while directory != workspace && std::fs::symlink_metadata(directory.join(relative)).is_err() {
        directory.pop();
    }
    directory
}

#[cfg(unix)]
/// `resolve_package_test`: the sink's own reading of the declared script, so
/// the route offers the narrow receipt only for a run the sink will resolve.
fn test_script(manager: &str, scripts: &Map<String, Value>, arguments: &[String]) -> bool {
    crate::contained_package_test::script_tokens(manager, arguments, Some(scripts)).is_ok()
}

/// `prepare_restricted_node_tool` for a script: local ESLint, no-emit
/// TypeScript or `vite build`, with no fix, output or shell tokens, run from
/// the tool's own entrypoint below the nearest `node_modules`.
fn tool_script(
    scripts: &Map<String, Value>,
    task: &str,
    tail: &[String],
    directory: &Path,
    workspace: &Path,
) -> Option<&'static str> {
    if lifecycle(scripts, task) {
        return None;
    }
    let script = scripts.get(task)?.as_str()?;
    // npm on Windows runs scripts through cmd.exe, whose operators and
    // variable expansion the plain word split does not model. Unix keeps the
    // quote-aware split, which already rejects unquoted operators.
    if cfg!(not(unix)) && !crate::sfrs_shlex::shell_operator_free(script) {
        return None;
    }
    let tokens = split_with(PLAIN_LEXER, script).ok()?;
    let (tool, body) = tokens.split_first()?;
    // The words after `--` are the run's own arguments, so the tool is gated
    // holding them: an `--outDir` or a redirection arriving that way is read
    // here rather than reaching the sink unseen.
    if !crate::contained_node_tool::passed_tail_reports_only(tool, tail) {
        return None;
    }
    let passed = [body, tail].concat();
    let arguments = passed.as_slice();
    let (_, entries, mode) = crate::contained_node_tool::supported_tool(tool, arguments)?;
    let build = mode == crate::contained_node_tool::ToolMode::Build;
    let reason = if build { NODE_BUILD } else { NODE_TOOL };
    if build && !build_output_allowed(arguments, Some((directory, workspace))) {
        return None;
    }
    if crate::contained_node_tool::writes_or_chains(arguments) {
        return None;
    }
    entries_installed(entries, directory, workspace).then_some(reason)
}

/// Whether the tool's entrypoint is installed where the sink stages it from.
#[cfg(unix)]
fn entries_installed(entries: &[&str], directory: &Path, workspace: &Path) -> bool {
    tool_entry_installed(entries, directory, workspace)
}

/// Windows stages a flat npm or Yarn classic install only.
#[cfg(not(unix))]
fn entries_installed(entries: &[&str], directory: &Path, workspace: &Path) -> bool {
    staged_install(directory, workspace, entries)
}

#[cfg(unix)]
/// Whether the tool is installed where the sink resolves it.
///
/// A tool that publishes one entrypoint per major is installed under
/// whichever spelling its version uses, and the sink resolves the same set.
/// A receipt issued for a tool that is not there names a run the sink cannot
/// make, so the command belongs on the generic route instead.
fn tool_entry_installed(entries: &[&str], directory: &Path, workspace: &Path) -> bool {
    entries.iter().any(|entry| {
        let relative = format!("node_modules/{entry}");
        let modules = nearest(directory, workspace, &relative).join("node_modules");
        // `node_modules` may be a link to another directory in the workspace.
        // Compare the entry with that directory after both are canonical,
        // which is what the sink's path check does.
        let Ok(modules) = std::fs::canonicalize(&modules) else {
            return false;
        };
        std::fs::canonicalize(modules.join(entry))
            .is_ok_and(|resolved| resolved.is_file() && resolved.starts_with(&modules))
    })
}

#[cfg(test)]
mod heredoc_tests {
    use super::python_heredoc_reason;
    use crate::pretool::PathContext;

    fn reason(command: &str, dialect: &str) -> Option<&'static str> {
        let directory = tempfile::tempdir().unwrap();
        let cwd = directory.path().to_str().unwrap().to_owned();
        let model = crate::parse_command(&crate::CommandModelRequestV1 {
            command: command.to_owned(),
            dialect: dialect.to_owned(),
            transport: "shell_string".into(),
            extraction_provenance: "guard-shell".into(),
        })
        .ok()?;
        python_heredoc_reason(
            &model,
            PathContext {
                cwd: Some(&cwd),
                ..Default::default()
            },
        )
    }

    #[cfg(not(unix))]
    #[test]
    fn windows_tsx_loader_relaunch_is_workspace_bound() {
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let session = workspace.path().canonicalize().unwrap();
        let loader = |root: &std::path::Path| {
            let path = root.join("node_modules/tsx/dist/loader.mjs");
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, "").unwrap();
            url::Url::from_file_path(path).unwrap().to_string()
        };
        let installed = loader(workspace.path());
        let argv = |value: String| {
            vec![
                "node.exe".to_owned(),
                "--import".to_owned(),
                value,
                "--test".to_owned(),
                "example.test.ts".to_owned(),
            ]
        };
        assert_eq!(
            super::sink_tsx_launch(&argv(installed.clone()), &session),
            Some(vec![
                "tsx".to_owned(),
                "--test".to_owned(),
                "example.test.ts".to_owned(),
            ])
        );
        for rejected in [
            loader(outside.path()),
            format!("{installed}?unexpected=1"),
            format!("{installed}#fragment"),
            installed.replace("loader.mjs", "missing.mjs"),
        ] {
            assert!(super::sink_tsx_launch(&argv(rejected), &session).is_none());
        }
    }

    #[test]
    fn a_python_heredoc_takes_the_inline_evaluation_route() {
        assert_eq!(
            reason(
                "python3 - <<'PY'\nimport sys\nprint(sys.version)\nPY",
                "posix"
            ),
            Some("native_python_eval_readonly_containment_required")
        );
        assert_eq!(
            reason("python3 -I - <<'PY'\nprint('it''s')\nPY\n", "posix"),
            Some("native_python_eval_readonly_containment_required")
        );
        for command in [
            "python3 - <<'PY'\nprint(1)\nPY\nrm -rf x",
            "python3 - <<PY\nprint('$(id)')\nPY",
            "cd .. && python3 - <<'PY'\nprint(1)\nPY",
            "sudo python3 - <<'PY'\nprint(1)\nPY",
        ] {
            assert_eq!(reason(command, "posix"), None, "{command:?}");
        }
        assert_eq!(reason("python3 - <<'PY'\nprint(1)\nPY", "powershell"), None);
    }

    /// A host with no workspace sandbox gives a heredoc the read-only
    /// evaluation route its `python -c` spelling takes, not a review.
    #[cfg(unix)]
    #[test]
    fn a_heredoc_without_the_workspace_sandbox_runs_where_its_inline_spelling_does() {
        if crate::pretool::workspace_sandbox_available() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let (home, workspace) = (root.join("home"), root.join("work/proj"));
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(workspace.join("pkg")).unwrap();
        std::fs::write(
            workspace.join("pkg/__init__.py"),
            "def f():\n    return 1\n",
        )
        .unwrap();
        std::fs::write(
            workspace.join("pyproject.toml"),
            "[project]\nname = 'pkg'\n",
        )
        .unwrap();
        let verdict = |command: &str| {
            let result = crate::pretool::evaluate_pre_tool_envelope_with_context(
                "claude-code",
                "PreToolUse",
                &serde_json::json!({
                    "hook_event_name": "PreToolUse",
                    "tool_name": "Bash",
                    "tool_input": {"command": command},
                }),
                None,
                None,
                home.to_str(),
                workspace.to_str(),
            );
            (result.minimum_action, result.reason_code)
        };
        let eval = (
            "sandbox-required".to_owned(),
            "native_python_eval_readonly_containment_required".to_owned(),
        );
        assert_eq!(
            verdict("python3 -c \"\nfrom pkg import f\nprint(f())\n\""),
            eval
        );
        assert_eq!(
            verdict("python3 << 'EOF'\nfrom pkg import f\nprint(f())\nEOF"),
            eval
        );
        // A body the inline route does not run keeps its review.
        assert_ne!(
            verdict("python3 << 'EOF'\nimport os\nos.remove('/etc/hosts')\nEOF"),
            eval
        );
    }
}
