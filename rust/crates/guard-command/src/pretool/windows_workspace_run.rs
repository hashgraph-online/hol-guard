//! One local tool run in a Windows workspace chain: the program it starts,
//! its arguments as the private copy of the root reads them, and what the
//! sink does with its output.
use super::home_bun::{self, HOME_BUN, HOME_BUN_MARK};
use super::scratch::scratch_target;
use super::{files, inline, plain, remove, within, Program, Run, Stderr};
use crate::pretool::contained_wrapper_plan::ContainedOutput;
use crate::pretool::sink_peel::{
    filter_chain, operator, passthrough, python_resolved, stderr_redirect, word, Token,
    CORE_ARGUMENT_REJECT,
};
use std::path::{Component, Path, PathBuf};

/// The bounds a `--max-old-space-size` option may name, in MiB.
const HEAP_MEGABYTES: std::ops::RangeInclusive<u32> = 16..=131_072;
/// Tools whose `node_modules/.bin` shim names a package the planner can run.
const SHIMMED_TOOLS: &[&str] = &["vite", "eslint", "tsc", "prettier"];

pub(super) fn run(
    tokens: &[Token],
    current: &Path,
    root: &Path,
    home: Option<&str>,
    wide: bool,
) -> Option<Run> {
    let (command, filters) = match tokens.iter().position(|token| operator(token) == Some("|")) {
        Some(index) => (&tokens[..index], Some(&tokens[index + 1..])),
        None => (tokens, None),
    };
    let (words, redirect) = stderr_redirect(command);
    // `> file` after the words is the one file redirect read. Anything else
    // that is left an operator (`>>`, `<`, `&>`, a second `>`) is refused
    // below with the other operator words.
    let (words, file) = match words {
        [rest @ .., sign, target] if operator(sign) == Some(">") && !target.1 => {
            (rest, Some(target.0.as_str()))
        }
        _ => (words, None),
    };
    // The file takes the whole output, so a filter after it would read none.
    if file.is_some() && filters.is_some() {
        return None;
    }
    let stages = match filters {
        Some(filters) => Some(filter_chain(filters).ok()?),
        None => None,
    };
    // `2>/dev/null` is the shell's own and is applied by the sink; a merge
    // before a filter is the filter's input, and a bare merge is one stream.
    let stderr = match redirect {
        Some("2>/dev/null") => Stderr::Discard,
        Some("2>&1") => Stderr::Merge,
        _ => Stderr::Keep,
    };
    let merged = stderr == Stderr::Merge;
    let output = stages.map(|stages| output(stages, merged));
    if words.iter().any(|token| token.1) || words.is_empty() {
        return None;
    }
    let words: Vec<&str> = words.iter().map(word).collect();
    let (program, rest) = program(&words, current, root, home)?;
    // The program text ends the words of a `python3 -c` and goes to the
    // interpreter as one argument, so a `;` or `>` inside it is Python, not
    // the shell's. A run whose output goes to a file keeps the whole screen.
    let typed = wide && file.is_none() && inline::typed(&program);
    let screened = &words[..words.len() - usize::from(typed)];
    if screened
        .iter()
        .any(|word| word.chars().any(|c| CORE_ARGUMENT_REJECT.contains(c)))
    {
        return None;
    }
    // An inline Python run is read only when `> file` takes its output or a
    // workspace `PYTHONPATH` setting is carried in front of it, which the
    // read-only route does not take; any other `python3 -c` keeps the route
    // it had, unless only the workspace sandbox reads the list.
    if matches!(&program, Program::Python { environment, .. } if environment.is_empty())
        && file.is_none()
        && !wide
    {
        return None;
    }
    if matches!(program, Program::PythonScript { .. })
        && !rest.is_empty()
        && (!wide || rest.iter().any(|argument| steps_up(argument)))
    {
        return None;
    }
    // `> /tmp/<name>.log` is a scratch log the sink keeps in the profile's
    // temporary folder; any other `/tmp` word keeps its review.
    let (redirect_file, scratch_log) = match file {
        Some(file) if file.starts_with("/tmp/") => (Some(scratch_target(file, home)?), true),
        Some(file) => {
            let target = redirect_target(file, current, root).or_else(|| {
                // Only the sandbox makes a folder and saves into it in one list.
                files::save_in_new_folder(file, current, root)
                    .filter(|entry| wide && !withheld(entry, root))
            });
            (Some(target?), false)
        }
        None => (None, false),
    };
    let arguments = rest
        .iter()
        .map(|argument| relative_argument(argument, current, root))
        .collect();
    Some(Run {
        cwd: python_resolved(current, current.to_path_buf()),
        program,
        arguments,
        // The merge belongs to the filter that reads it once there is one.
        stderr: if output.is_some() && merged {
            Stderr::Keep
        } else {
            stderr
        },
        output,
        redirect: redirect_file,
        scratch_log,
    })
}

/// Whether an argument names a folder above the one the run starts in.
fn steps_up(argument: &str) -> bool {
    argument
        .split(['/', '\\', '=', ':', ','])
        .any(|part| part == "..")
}

/// The file a `> target` names, as the entry the sink writes inside `root`.
///
/// The word is a plain relative name: no drive, stream or device name, no
/// expansion, and nothing that starts like an option. Its directory resolves
/// inside `root`, and the entry is not Git's own directory, a link or a
/// directory, by the same reading as the operand of `rm`.
///
/// The sink writes the file itself, in the live folder, so no sandbox stands
/// between the save and a file the sandbox withholds: a credential name keeps
/// its review, whether the file exists yet or not.
fn redirect_target(target: &str, current: &Path, root: &Path) -> Option<PathBuf> {
    let target = target.strip_prefix("./").unwrap_or(target);
    if !plain(target)
        || target.starts_with('-')
        || target.contains([':', '%'])
        || target.split('/').any(device_name)
    {
        return None;
    }
    remove::removable(target, current, root, false).filter(|entry| !withheld(entry, root))
}

/// Recheck the typed save's parent and leaf by the same proof the original
/// redirect reader used. The wider execution reader may plan a missing
/// parent, but the pre-tool gate must not infer a new automatic admission
/// from that ability.
pub(in crate::pretool) fn existing_save_target(root: &Path, file: &Path) -> bool {
    let Some((parent, name)) = file
        .parent()
        .zip(file.file_name().and_then(|name| name.to_str()))
    else {
        return false;
    };
    remove::removable(name, parent, root, false).as_deref() == Some(file) && !withheld(file, root)
}

/// Whether the sandbox withholds `entry` or a folder it is in, by its name as
/// written or as stored: Windows also opens a file by its short name and with
/// dots after it.
fn withheld(entry: &Path, root: &Path) -> bool {
    let named = |path: &Path| {
        let path = path.to_string_lossy().replace('\\', "/");
        let trimmed: Vec<&str> = path
            .split('/')
            .map(|part| part.trim_end_matches(['.', ' ']))
            .collect();
        crate::credential_patterns::withholds(&path)
            || crate::credential_patterns::withholds(&trimmed.join("/"))
    };
    let below = |path: &Path, root: &Path| {
        path.strip_prefix(root)
            .map_or(true, |inside| inside.ancestors().any(named))
    };
    below(entry, root)
        || std::fs::canonicalize(entry).is_ok_and(|stored| {
            std::fs::canonicalize(root).map_or(true, |root| below(&stored, &root))
        })
}

/// Whether Windows opens `segment` as a device (`NUL`, `CON.log`, `COM1`)
/// rather than a file.
pub(super) fn device_name(segment: &str) -> bool {
    let stem = segment
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    matches!(stem.as_str(), "con" | "prn" | "aux" | "nul")
        || (stem.len() == 4
            && (stem.starts_with("com") || stem.starts_with("lpt"))
            && stem.ends_with(|c: char| c.is_ascii_digit()))
}

/// The output the sink keeps of a run piped through `stages`.
pub(super) fn output(stages: Vec<Vec<String>>, merge_stderr: bool) -> ContainedOutput {
    let bounded = match stages.as_slice() {
        [stage] if stage.len() == 2 && matches!(stage[0].as_str(), "head" | "tail") => Some((
            if stage[0] == "head" { "head" } else { "tail" },
            stage[1].parse().unwrap_or(0),
        )),
        _ => None,
    };
    match bounded {
        Some((kind, count)) => ContainedOutput {
            kind,
            count,
            merge_stderr,
            ..passthrough()
        },
        None => ContainedOutput {
            kind: "pipe",
            merge_stderr,
            stages,
            ..passthrough()
        },
    }
}

fn program<'a>(
    words: &'a [&'a str],
    current: &Path,
    root: &Path,
    home: Option<&str>,
) -> Option<(Program, &'a [&'a str])> {
    let (first, rest) = words.split_first()?;
    // One `PYTHONPATH=<folder>` in front of a virtual environment's pytest
    // launcher is carried to the contained run.
    if let Some(value) = first.strip_prefix("PYTHONPATH=") {
        return super::pytest_path::carried(value, program(rest, current, root, home), current);
    }
    // `python3 -c <source>`, with only the flags a heredoc run may carry, for
    // [`run`] to read when its output goes to a file. The hook judges the
    // source as it judges a heredoc's and keeps the review of a run that does
    // not start at the root.
    if matches!(*first, "python3" | "python") {
        let command: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
        let runtime_arguments = crate::contained_argv::python_runtime_args(&command)?;
        let operands = &command[runtime_arguments.len() + 1..];
        return match operands {
            [flag, source] if flag == "-c" => Some((
                Program::Python {
                    interpreter: (*first).to_owned(),
                    runtime_arguments,
                    source: source.clone(),
                    environment: Vec::new(),
                    timeout_seconds: None,
                },
                &[],
            )),
            // The standard library test runner and its own arguments. No
            // other module: `-m pip`, `-m http.server` and the rest keep the
            // review they have.
            [flag, module, ..] if flag == "-m" && module == "unittest" => Some((
                Program::PythonModule {
                    interpreter: (*first).to_owned(),
                    runtime_arguments: runtime_arguments.clone(),
                    module: module.clone(),
                },
                &rest[runtime_arguments.len() + 2..],
            )),
            // One script of the workspace: the file is a plain `.py` entry
            // inside the root, not a link or Git's own directory, named by a
            // path that stays below the directory it runs from. [`run`]
            // decides whether arguments may follow it.
            [script, ..] => {
                script_entry(script, current, root)?;
                let after = runtime_arguments.len() + 1;
                Some((
                    Program::PythonScript {
                        interpreter: (*first).to_owned(),
                        runtime_arguments,
                        script: script.clone(),
                    },
                    &rest[after..],
                ))
            }
            _ => None,
        };
    }
    if first.strip_prefix(HOME_BUN_MARK) == Some(&HOME_BUN[1..]) {
        let (entry, tail) = rest.split_first()?;
        return Some((
            Program::Bun {
                entry: installed_file(entry, current, root)?,
                runtime: Some(home_bun::runtime(home?)?),
            },
            tail,
        ));
    }
    if bare(first, "node") {
        let mut runtime_arguments = Vec::new();
        let mut rest = rest;
        if let Some((option, tail)) = rest.split_first() {
            if option.starts_with("--") {
                heap_option(option)?;
                runtime_arguments.push((*option).to_owned());
                rest = tail;
            }
        }
        let (entry, tail) = rest.split_first()?;
        return Some((
            Program::Node {
                runtime_arguments,
                entry: installed_file(entry, current, root)?,
            },
            tail,
        ));
    }
    if bare(first, "cargo") {
        return super::cargo_step::program(rest, current, root);
    }
    if bare(first, "go") {
        return super::go_step::program(rest, current, root);
    }
    if bare(first, "bun") {
        let (entry, tail) = rest.split_first()?;
        return Some((
            Program::Bun {
                entry: installed_file(entry, current, root)?,
                runtime: None,
            },
            tail,
        ));
    }
    // `npx <tool>`, `bunx <tool>` and `pnpm exec <tool>` start the bin a
    // package installed in this directory's `node_modules` declares, when
    // there is one. Only that case is planned: the sink starts the bin's own
    // entry under Node in a sandbox with no network, so nothing is fetched or
    // installed, and the run is the `node <entry>` run already planned above.
    if let Some(words) = local_runner_words(first, rest) {
        let (name, tail) = words.split_first()?;
        // The runner puts every `node_modules/.bin` from this directory up on
        // the path, so a bin a workspace hoisted to its root is found from a
        // package below it. The search stops at the root.
        let entry = current
            .ancestors()
            .take_while(|directory| directory.starts_with(root))
            .find_map(|directory| local_bin_entry(name, directory, root))?;
        // `bunx` starts a bin under Node only when its shebang names Node.
        // The sink starts the entry under a plain `node`, so a shebang that
        // carries Node options (`env -S node --expose-gc`) would lose them:
        // that bin is not planned for any runner.
        match node_shebang(&entry) {
            Shebang::PlainNode => {}
            Shebang::Missing if !bare(first, "bunx") => {}
            _ => return None,
        }
        return Some((
            Program::Node {
                runtime_arguments: Vec::new(),
                entry,
            },
            tail,
        ));
    }
    // A package's own shim, spelled by path. npm on Windows writes the shim
    // as a file, while a checkout installed elsewhere can hold the link npm
    // makes on Unix; either way the sink starts the tool's own entry, so the
    // shim is judged by the `node_modules/.bin` it is spelled in.
    if !first.contains(['/', '\\']) {
        return None;
    }
    if let Some(launcher) = pytest_launcher(first, current, root, home) {
        return Some((
            Program::Pytest {
                launcher,
                python_path: None,
            },
            rest,
        ));
    }
    installed_file(first, current, root)?;
    let spelled = Path::new(first);
    let tool = spelled.file_name()?.to_str()?.to_ascii_lowercase();
    (shim_directory(spelled, current, root)
        && SHIMMED_TOOLS.contains(&tool.as_str())
        && spelled.extension().is_none())
    .then_some((Program::Shim { tool }, rest))
}

/// The names a virtual environment gives its pytest launcher.
const PYTEST_LAUNCHERS: &[&str] = &["pytest", "pytest.exe", "py.test", "py.test.exe"];
/// The folders a virtual environment keeps its launchers in.
const ENVIRONMENT_BINARIES: &[&str] = &["bin", "Scripts"];

/// The launcher a `<environment>/<bin|Scripts>/pytest` word names, when it is
/// a plain relative path to a file inside `root` whose folder belongs to a
/// virtual environment (`pyvenv.cfg` beside it). One whose base Python is on
/// this machine and could not start in the sandbox keeps its review. Anything
/// else about that interpreter is decided by the sink's pytest planner, as for
/// the same command on its own.
fn pytest_launcher(first: &str, current: &Path, root: &Path, home: Option<&str>) -> Option<String> {
    let name = first.rsplit('/').next()?;
    if !PYTEST_LAUNCHERS
        .iter()
        .any(|launcher| name.eq_ignore_ascii_case(launcher))
        || !plain(first)
        || first.starts_with(['-', '/', '~', '$'])
        || first.contains(['\\', ':', '%'])
        || !crate::contained_argv::workspace_script_path(first)
        || first.split('/').any(device_name)
    {
        return None;
    }
    let entry = remove::removable(first, current, root, false)?;
    if !std::fs::metadata(&entry).ok()?.is_file() {
        return None;
    }
    let binaries = entry.parent()?;
    let folder = binaries.file_name()?.to_str()?;
    let environment = binaries.parent()?;
    (ENVIRONMENT_BINARIES
        .iter()
        .any(|named| folder.eq_ignore_ascii_case(named))
        && within(environment, root)
        && python_resolved(environment, environment.to_path_buf())
            != python_resolved(root, root.to_path_buf())
        && std::fs::metadata(environment.join("pyvenv.cfg")).is_ok_and(|entry| entry.is_file())
        && !super::super::windows_pytest_base::records_refused_base(
            environment,
            root,
            home.map(Path::new),
        ))
    .then(|| first.to_owned())
}

/// The file a `python3 <script>` names, when it is a plain `.py` file inside
/// `root` that a relative path from `current` reaches.
fn script_entry(script: &str, current: &Path, root: &Path) -> Option<PathBuf> {
    let named = script
        .rsplit('/')
        .next()
        .is_some_and(|name| name.len() > 3 && name.ends_with(".py"));
    if !named
        || !plain(script)
        || script.starts_with(['-', '/', '~', '$'])
        || script.contains(['\\', ':', '%'])
        || !crate::contained_argv::workspace_script_path(script)
        || script.split('/').any(device_name)
    {
        return None;
    }
    let entry = remove::removable(script, current, root, false)?;
    std::fs::metadata(&entry).ok()?.is_file().then_some(entry)
}

/// The largest package manifest read to find a bin's entry.
const MAX_MANIFEST_BYTES: u64 = 1 << 20;

/// The words after a local package runner, from the tool name on: `npx` and
/// `bunx` with only the flags that refuse an install, and `pnpm exec` with
/// none. `Some(&[])` for a runner spelled with any other option, which plans
/// nothing; `None` when `first` is not such a runner.
fn local_runner_words<'a>(first: &str, rest: &'a [&'a str]) -> Option<&'a [&'a str]> {
    let refusals: &[&str] = if bare(first, "npx") {
        &["--no-install", "--no"]
    } else if bare(first, "bunx") {
        &["--no-install"]
    } else if bare(first, "pnpm") && rest.first() == Some(&"exec") {
        return Some(&rest[1..]);
    } else {
        return None;
    };
    let skip = rest
        .iter()
        .take_while(|word| refusals.contains(word))
        .count();
    let words = &rest[skip..];
    match words.first() {
        Some(name) if !name.starts_with('-') => Some(words),
        _ => Some(&[]),
    }
}

/// The entry of the bin `name` that the package installed in `current`'s
/// `node_modules` declares, as long as `node_modules/.bin` holds that bin,
/// which is where the runner looks first. The entry must be a script Node
/// runs, inside `root`'s `node_modules`.
pub(super) fn local_bin_entry(name: &str, current: &Path, root: &Path) -> Option<PathBuf> {
    if name.is_empty()
        || name.starts_with(['.', '-'])
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return None;
    }
    let modules = current.join("node_modules");
    let shims = modules.join(".bin");
    if !["", ".cmd"]
        .iter()
        .any(|suffix| std::fs::symlink_metadata(shims.join(format!("{name}{suffix}"))).is_ok())
    {
        return None;
    }
    let dependency = crate::package_intent_parser::local_executable_package_alias(name);
    let manifest_path = modules.join(dependency).join("package.json");
    if std::fs::metadata(&manifest_path).ok()?.len() > MAX_MANIFEST_BYTES {
        return None;
    }
    let manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest_path).ok()?).ok()?;
    let declared = match manifest.get("bin")? {
        serde_json::Value::String(bin) => {
            let package = manifest.get("name")?.as_str()?;
            (package.rsplit('/').next() == Some(name)).then_some(bin.as_str())?
        }
        serde_json::Value::Object(bins) => bins.get(name)?.as_str()?,
        _ => return None,
    };
    let declared = Path::new(declared);
    if declared.is_absolute()
        || declared
            .components()
            .any(|part| !matches!(part, Component::Normal(_) | Component::CurDir))
    {
        return None;
    }
    let script = declared.extension().is_none_or(|extension| {
        ["js", "cjs", "mjs"]
            .iter()
            .any(|known| extension.eq_ignore_ascii_case(known))
    });
    if !script {
        return None;
    }
    let mut word = format!("node_modules/{dependency}");
    for part in declared.components() {
        if let Component::Normal(part) = part {
            word.push('/');
            word.push_str(part.to_str()?);
        }
    }
    let entry = installed_file(&word, current, root)?;
    // The declared path stays inside the package as written; a link in it
    // must not lead the entry into another package's files.
    let package = std::fs::canonicalize(modules.join(dependency)).ok()?;
    let resolved = std::fs::canonicalize(&entry).ok()?;
    resolved.starts_with(&package).then_some(entry)
}

/// What the first line of a bin's entry says about how it starts.
#[derive(Debug, PartialEq, Eq)]
enum Shebang {
    /// No `#!` line: the runner starts the file under Node.
    Missing,
    /// `#!/usr/bin/env node` or `#!<path>/node`, with nothing after Node.
    PlainNode,
    /// Another interpreter, Node with options, or an unreadable file.
    Other,
}

/// The shebang of `entry`.
fn node_shebang(entry: &Path) -> Shebang {
    use std::io::{BufRead, BufReader, Read};
    let Ok(file) = std::fs::File::open(entry) else {
        return Shebang::Other;
    };
    let mut line = String::new();
    if BufReader::new(file.take(256)).read_line(&mut line).is_err() {
        return Shebang::Other;
    }
    let Some(command) = line.strip_prefix("#!") else {
        return Shebang::Missing;
    };
    let words: Vec<&str> = command.split_whitespace().collect();
    let interpreter = |word: &str| word.rsplit('/').next() == Some("node");
    let plain = match words.as_slice() {
        [program] => interpreter(program),
        [env, program] => env.rsplit('/').next() == Some("env") && *program == "node",
        _ => false,
    };
    if plain {
        Shebang::PlainNode
    } else {
        Shebang::Other
    }
}

/// Whether `spelled` sits directly in a `node_modules/.bin` directory inside
/// `root`, read with the directory resolved and the file name as written. A
/// `node_modules` borrowed through a link counts as the one it is spelled in.
fn shim_directory(spelled: &Path, current: &Path, root: &Path) -> bool {
    let Some(directory) = spelled
        .parent()
        .and_then(|parent| std::fs::canonicalize(current.join(parent)).ok())
    else {
        return false;
    };
    let modules = directory.parent();
    directory.file_name().is_some_and(|name| name == ".bin")
        && modules
            .and_then(Path::file_name)
            .is_some_and(|name| name == "node_modules")
        && (directory.starts_with(root)
            || spelled_modules(spelled, current, root).as_deref() == modules)
}

/// `first` as the shell finds it on `PATH`: the bare name, with or without
/// `.exe`, never a path that would name another program.
pub(super) fn bare(first: &str, name: &str) -> bool {
    let lower = first.to_ascii_lowercase();
    lower == name || lower == format!("{name}.exe")
}

fn heap_option(argument: &str) -> Option<u32> {
    let value = argument.strip_prefix("--max-old-space-size=")?;
    if value.is_empty() || value.len() > 6 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value
        .parse::<u32>()
        .ok()
        .filter(|size| HEAP_MEGABYTES.contains(size))
}

/// A file a word names that lies inside a `node_modules` directory of `root`.
/// A checkout may borrow its `node_modules` from another checkout through a
/// link, as a Git worktree beside its main checkout often does, and the
/// planner stages the linked directory as it does a real one; such a file is
/// read through the `node_modules` the word is spelled in.
fn installed_file(word: &str, current: &Path, root: &Path) -> Option<PathBuf> {
    let file = std::fs::canonicalize(current.join(word)).ok()?;
    if !file.is_file() {
        return None;
    }
    let inside = file.strip_prefix(root).is_ok_and(|inside| {
        inside
            .components()
            .any(|part| matches!(part, Component::Normal(name) if name == "node_modules"))
    });
    (inside
        || spelled_modules(Path::new(word), current, root)
            .is_some_and(|modules| file.starts_with(modules)))
    .then_some(file)
}

/// The resolved `node_modules` directory `spelled` reaches from `current`:
/// the first `node_modules` it names, reached through real directories of
/// `root` with nothing but plain names on the way, and itself a directory of
/// that name wherever its link leads.
fn spelled_modules(spelled: &Path, current: &Path, root: &Path) -> Option<PathBuf> {
    let mut directory = current.to_path_buf();
    for part in spelled.components() {
        match part {
            Component::CurDir => {}
            Component::Normal(name) if name == "node_modules" => {
                let real = std::fs::canonicalize(&directory).ok()? == directory;
                let modules = std::fs::canonicalize(directory.join(name)).ok()?;
                let named = modules
                    .file_name()
                    .is_some_and(|name| name.eq_ignore_ascii_case("node_modules"));
                return (real && directory.starts_with(root) && named && modules.is_dir())
                    .then_some(modules);
            }
            Component::Normal(name) => directory.push(name),
            _ => return None,
        }
    }
    None
}

/// An argument naming a path inside `root` as the path from `current`, which
/// reads the same file in the private copy of the root. Any other argument is
/// returned as written.
pub(super) fn relative_argument(argument: &str, current: &Path, root: &Path) -> String {
    let (prefix, path) = match argument.split_once('=') {
        Some((option, value)) if option.starts_with('-') => (format!("{option}="), value),
        _ => (String::new(), argument),
    };
    let spelled = Path::new(path);
    if !spelled.is_absolute() {
        return argument.to_owned();
    }
    // `root` is the resolved path, so the argument is resolved the same way;
    // a path that does not exist yet is resolved through its nearest existing
    // parent so both carry the same prefix.
    let named = resolved_with_missing_tail(spelled);
    let Ok(inside) = named.strip_prefix(root) else {
        return argument.to_owned();
    };
    let Ok(from) = current.strip_prefix(root) else {
        return argument.to_owned();
    };
    let mut relative: PathBuf = from.components().map(|_| Component::ParentDir).collect();
    relative.push(inside);
    let text = relative.to_string_lossy().replace('\\', "/");
    format!("{prefix}{}", if text.is_empty() { "." } else { &text })
}

/// `path` resolved, with a tail that does not exist yet appended to its
/// nearest resolved parent. A tail holding `.` or `..` is left as written,
/// because it cannot be shown to stay where it appears to.
fn resolved_with_missing_tail(path: &Path) -> PathBuf {
    if let Ok(found) = std::fs::canonicalize(path) {
        return found;
    }
    let mut tail = Vec::new();
    let mut parent = path;
    while let Some(next) = parent.parent() {
        let Some(name) = parent.file_name() else {
            return path.to_path_buf();
        };
        tail.push(name);
        if let Ok(found) = std::fs::canonicalize(next) {
            let mut resolved = found;
            resolved.extend(tail.iter().rev());
            return resolved;
        }
        parent = next;
    }
    path.to_path_buf()
}
