//! Local preflight. No compiler, project script or network request runs here.
use super::{launched, raise_notice, GuardHookEnvelopeV2, Path, PreToolResultV1, Value};
use crate::claim_reuse_binding::sync_state_payload;
use crate::local_store_read::{open_read_only, STORE_FILE_NAME};
use crate::workspace_snapshot_file::{hash_stable, DirHandle, Kind};
use guard_command::blood_free_list::{self, compiler_version, notice_covers};
use std::ffi::OsStr;
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

/// Present once Guard has said that it downloads the public list.
const LIST_NOTICE: &str = "blood-list-notice";
const LIST_NOTICE_TEXT: &str = "Guard downloads a list of known Blood problems from hol.org and checks it on this machine. It does not send what you install.";

/// Present once Guard has checked a Blood project, with or without Blood here.
const PROJECT_MARK: &str = "blood-project-checked";

/// What this machine knows about published compiler notices.
#[derive(Default)]
struct Notices {
    rows: Option<Value>,
    /// Whether this machine has an account.
    account: bool,
    /// Whether the list with these rows is still in date.
    current: bool,
}

/// The published compiler notices: the workspace's list with an account, the
/// public one otherwise.
fn notices(home: &Path) -> Notices {
    let mut found = Notices::default();
    let Ok(Some(db)) = open_read_only(&home.join(STORE_FILE_NAME)) else {
        return found;
    };
    let read = |key| -> Option<Value> {
        let text = sync_state_payload(&db, key).ok()??;
        serde_json::from_str(&text).ok()
    };
    let workspace = read("oauth_local_credentials").and_then(|scope| workspace_id(&scope));
    found.account = workspace.is_some();
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return found;
    };
    let now = now.as_secs();
    let own = workspace.as_deref().and_then(|id| {
        let raw = read(guard_command::blood_index::CACHE_KEY)?;
        let keys = read("supply_chain_bundle_keyring")?;
        let expires_at = guard_command::blood_index::verify(&raw, &keys, id, now, true)?.expires_at;
        // An index without notices leaves them to the public list.
        let rows = &raw["payload"]["index"]["compilerNotices"];
        rows.is_array().then(|| (rows.clone(), expires_at))
    });
    let public = || {
        let raw = read(blood_free_list::CACHE_KEY)?;
        let list = blood_free_list::verify(&raw, now, true)?;
        Some((list.compiler_notices.clone(), list.expires_at))
    };
    if let Some((rows, expires_at)) = blood_free_list::current_first(own, public, now) {
        found.current = now < expires_at;
        found.rows = Some(rows);
    }
    found
}

fn workspace_id(scope: &Value) -> Option<String> {
    let id = scope["workspace_id"].as_str()?.trim();
    (!id.is_empty()).then(|| id.to_owned())
}

/// Whether this machine has Blood, so the public list is of use to it.
pub(crate) fn uses_blood(guard_home: &Path) -> bool {
    let on_path = || {
        let name = if cfg!(windows) { "blood.exe" } else { "blood" };
        std::env::var_os("PATH").is_some_and(|path| {
            std::env::split_paths(&path).any(|dir| dir.is_absolute() && dir.join(name).is_file())
        })
    };
    guard_home.join(LIST_NOTICE).exists()
        || dirs_home().is_some_and(|home| home.join(".blood").is_dir())
        || on_path()
}

/// Whether the index of the workspace can change a result on this machine.
pub(crate) fn checks_blood(guard_home: &Path) -> bool {
    guard_home.join(PROJECT_MARK).exists() || uses_blood(guard_home)
}

fn dirs_home() -> Option<std::path::PathBuf> {
    let name = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(name)
        .map(std::path::PathBuf::from)
        .filter(|home| home.is_absolute())
}

/// Say once, on the first Blood command without an account, what Guard
/// downloads. It never changes the decision about the command.
fn announce(guard_home: &Path, result: PreToolResultV1) -> PreToolResultV1 {
    // The question about a tool that is not set up has its own text, so the
    // sentence counts as said only where an allowed tool shows it.
    if crate::connector_setup::is_non_recognition(Some(&result.reason_code)) {
        if guard_home.join(LIST_NOTICE).exists() {
            return result;
        }
        return tell(result, LIST_NOTICE_TEXT.to_owned());
    }
    match first_notice(guard_home) {
        Some(text) => tell(result, text.to_owned()),
        None => result,
    }
}

/// The sentence about the download, the first time only. From then on the next
/// refresh downloads the list.
fn first_notice(guard_home: &Path) -> Option<&'static str> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(guard_home.join(LIST_NOTICE))
        .is_ok()
        .then_some(LIST_NOTICE_TEXT)
}

/// `result` once the person's own grant answers its question. The grant says
/// who may run, so what Guard has to say about Blood stays, as a warning.
pub(crate) fn granted(
    guard_home: &Path,
    result: &serde_json::Map<String, Value>,
) -> serde_json::Map<String, Value> {
    let reason = result.get("reason").and_then(Value::as_str);
    let notice = reason.and_then(|reason| kept_notice(guard_home, reason));
    let action = if notice.is_some() { "warn" } else { "allow" };
    let mut allowed = result.clone();
    let mut set = |key: &str, text: &str| allowed.insert(key.to_owned(), text.into());
    set("decision", "allow");
    set("minimum_action", action);
    set("policy_action", action);
    if let Some(notice) = notice {
        set("reason_code", super::OBSERVED);
        set("reason", &notice);
    }
    allowed
}

/// The sentences in `reason` that stay true once the tool itself is allowed:
/// the first word about the download and the hint about an old compiler.
fn kept_notice(guard_home: &Path, reason: &str) -> Option<String> {
    static HINT: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"^Blood \d+\.\d+\.\d+ has published compiler notices\. Update the compiler before using this project\.").expect("hint")
    });
    let mut rest = reason;
    let mut kept = Vec::new();
    loop {
        if let Some(tail) = rest.strip_prefix(LIST_NOTICE_TEXT) {
            kept.extend(first_notice(guard_home));
            rest = tail.trim_start();
        } else if let Some(found) = HINT.find(rest) {
            kept.push(found.as_str());
            rest = rest[found.end()..].trim_start();
        } else {
            break;
        }
    }
    (!kept.is_empty()).then(|| kept.join(" "))
}

/// Say the same in the result of a project check, for a machine where no agent
/// has run Blood yet.
pub(crate) fn announce_list(guard_home: &Path, credentials: Option<&Value>, checked: &mut Value) {
    if checked["present"] != true {
        return;
    }
    if credentials.and_then(workspace_id).is_some() {
        let _ = std::fs::write(guard_home.join(PROJECT_MARK), "");
        return;
    }
    if let (Some(text), Some(warnings)) =
        (first_notice(guard_home), checked["warnings"].as_array_mut())
    {
        warnings.push(serde_json::json!({"code": "blood_list_notice", "message": text}));
    }
}

fn linked(mut dir: DirHandle, remaining: &mut usize, depth: usize) -> bool {
    for name in dir.names_up_to(*remaining).into_iter().flatten() {
        if *remaining == 0 {
            break;
        }
        *remaining -= 1;
        let Some(node) = dir.stat(&name) else {
            continue;
        };
        if node.kind == Kind::Symlink {
            return true;
        }
        if node.kind == Kind::Directory && depth < 6 {
            if let Ok(child) = dir.open_dir(&name, &node) {
                if linked(child, remaining, depth + 1) {
                    return true;
                }
            }
        }
    }
    false
}

fn store_link(root: &DirHandle) -> bool {
    let name = OsStr::new(".blood");
    let Some(node) = root.stat(name) else {
        return false;
    };
    node.kind == Kind::Symlink
        || (node.kind == Kind::Directory
            && root
                .open_dir(name, &node)
                .is_ok_and(|dir| linked(dir, &mut 256, 0)))
}

fn manifest(root: &DirHandle) -> Option<String> {
    let name = OsStr::new("package.blood");
    let node = root.stat(name)?;
    if node.kind != Kind::File || node.len > 131072 {
        return None;
    }
    let mut data = Vec::new();
    hash_stable(root.open_file(name)?, &node, 131072, Some(&mut data)).ok()?;
    String::from_utf8(data).ok()
}

// A compiler hint must not change an independent review or make it grantable.
pub(super) fn hint(result: PreToolResultV1, v: [u32; 3]) -> PreToolResultV1 {
    let message=format!("Blood {}.{}.{} has published compiler notices. Update the compiler before using this project.",v[0],v[1],v[2]);
    tell(result, message)
}

/// Add a sentence without changing what was decided.
fn tell(mut result: PreToolResultV1, message: String) -> PreToolResultV1 {
    if result.minimum_action == "allow" {
        return raise_notice(result, message, "warn", false);
    }
    result.reason = format!("{message} {}", result.reason);
    result
}

// Resolve only fixed path prefixes from the hook context. No shell expansion.
pub(super) fn cd_target(dir: &Path, home: &Path, path: &str) -> Option<std::path::PathBuf> {
    let (prefix, tail) = path.split_once('/').unwrap_or((path, ""));
    let (base, suffix) = match prefix {
        "$PWD" | "${PWD}" => (dir, tail.trim_start_matches('/')),
        "~" | "$HOME" | "${HOME}" if home.is_absolute() => (home, tail.trim_start_matches('/')),
        _ if path.starts_with('-') => return None,
        _ => (dir, path),
    };
    if suffix.contains(['$', '`', '*', '?', '[']) {
        return None;
    }
    Some(base.join(suffix))
}

pub(super) fn check(
    envelope: &GuardHookEnvelopeV2,
    command: &str,
    result: PreToolResultV1,
    action: &str,
    observe: bool,
) -> PreToolResultV1 {
    let source = &envelope.source;
    let Some(cwd) = source
        .cwd
        .as_deref()
        .map(Path::new)
        .filter(|p| p.is_absolute())
    else {
        return result;
    };
    let home = Path::new(&source.home_dir);
    let model = guard_command::command_model::parse_shell_command(
        command,
        Some(cwd),
        Some(home),
        "posix",
        "shell_string",
        "guard-shell",
        true,
    );
    #[derive(Clone)]
    struct Shell {
        known: super::Known,
        dir: std::path::PathBuf,
        options: guard_command::command_model::PipelineOptions,
        uncertain: bool,
    }
    let mut outer = Shell {
        known: super::Known::default(),
        dir: cwd.to_owned(),
        options: guard_command::command_model::PipelineOptions::from_wrappers(&model.wrapper_chain),
        uncertain: false,
    };
    let mut children = std::collections::BTreeMap::new();
    let mut incomplete = false;
    let mut launches = Vec::new();
    let mut used = false;
    let chars: Vec<_> = model.normalized_text.chars().collect();
    // The parser appends embedded commands. Visit them at their source position
    // so each child inherits the directory at launch and keeps its own changes.
    let mut ordered: Vec<_> = model.segments.iter().enumerate().collect();
    ordered.sort_by_key(|(_, segment)| segment.start);
    for (index, segment) in ordered {
        if model.syntax_only_heredoc(segment) {
            continue;
        }
        let context = segment
            .execution_context
            .rsplit_once(':')
            .map_or("top", |(key, _)| key);
        let shell = if context == "top" {
            &mut outer
        } else {
            children.entry(context).or_insert_with(|| outer.clone())
        };
        let directory = &shell.dir;
        let env = segment.env_launch(directory);
        let launch = match &env {
            Some((argv, _, _)) => argv.split_first().map(|(exe, args)| (exe.as_str(), args)),
            None => launched(segment),
        };
        if let Some((exe, args)) = launch {
            let blood = matches!(
                Path::new(exe).file_name().and_then(OsStr::to_str),
                Some("blood" | "blood.exe")
            );
            used |= blood;
            if blood
                && matches!(
                    args.first().map(String::as_str),
                    Some("check" | "test" | "run" | "build")
                )
            {
                let dir = env.as_ref().map_or(directory, |(_, dir, _)| dir);
                if shell.uncertain || launches.len() >= super::MAX_LAUNCHES {
                    incomplete = true;
                    break;
                }
                launches.push((
                    exe.to_owned(),
                    dir.clone(),
                    shell.known.path
                        && !segment.path_overridden
                        && env.as_ref().is_none_or(|(_, _, inherit)| *inherit),
                ));
            }
        }
        let pipeline = &mut shell.options;
        let parent =
            (segment.pipeline_index == 0 || pipeline.last_in_parent() || pipeline.uncertain)
                && model
                    .segments
                    .get(index + 1)
                    .is_none_or(|next| next.execution_context != segment.execution_context);
        if !parent {
            continue;
        }
        let conditional =
            guard_command::command_model::PipelineOptions::conditional(&chars, segment.start);
        pipeline.observe(
            segment.executable.as_deref().unwrap_or_default(),
            &segment.arguments,
            conditional,
        );
        match segment.executable.as_deref() {
            Some("cd") if conditional || (pipeline.uncertain && segment.pipeline_index != 0) => {
                shell.uncertain = true
            }
            Some("cd") => match segment.arguments.as_slice() {
                [path] => match cd_target(directory, home, path) {
                    Some(next) => {
                        // The shell can follow links that the inspector refuses.
                        if DirHandle::open_root(&next).is_some() {
                            shell.uncertain &= !Path::new(path).is_absolute();
                            shell.dir = next;
                        } else {
                            shell.uncertain = true;
                        }
                    }
                    None => shell.uncertain = true,
                },
                _ => shell.uncertain = true,
            },
            Some("pushd" | "popd" | "source" | "." | "eval") => shell.uncertain = true,
            _ => (),
        }
        shell.known = shell.known.after(segment);
    }
    if !used {
        return result;
    }
    let guard_home = Path::new(&source.guard_home);
    let notices = notices(guard_home);
    let result = if notices.account {
        result
    } else {
        announce(guard_home, result)
    };
    if launches.is_empty() && !incomplete {
        return result;
    }
    // An old list may be out of date about the notices: it asks, never stops.
    let action = match action {
        "allow" | "warn" | "review" => action,
        _ if notices.current => action,
        _ => "review",
    };
    let Some(data) = notices.rows else {
        return result;
    };
    let Some(rows) = data.as_array() else {
        return result;
    };
    let mut problem = None;
    let mut old = None;
    let known = |shape| rows.iter().any(|r| r["shape"].as_str() == Some(shape));
    for (exe, dir, path_known) in launches {
        let cwd = dir.as_path();
        let Some(root) = DirHandle::open_root(cwd) else {
            incomplete = true;
            continue;
        };
        let package = manifest(&root).unwrap_or_default();
        static LINKER: LazyLock<regex::Regex> = LazyLock::new(|| {
            regex::Regex::new(r#"(?m)^[^/\n]*?\b(?:ld_flags|linker|link_args|link_flags)\s*:\s*(?:\[[^\]]*?)?"(?:-L|-Wl,-rpath,)?(?:\./|@(?:loader_path|rpath)|[a-zA-Z0-9_-]+/|[\w.-]+\.(?:o|a)")"#).expect("link flag")
        });
        problem = problem.or_else(|| {
            if known("link inside the package store") && store_link(&root) {
                Some("a link in the package store")
            } else if known("project-relative linker file") && LINKER.is_match(&package) {
                Some("a project file in its linker settings")
            } else if known("bundled standard library")
                && root
                    .stat(OsStr::new("std"))
                    .is_some_and(|node| node.kind == Kind::Directory)
            {
                Some("a bundled standard library")
            } else {
                None
            }
        });
        static PIN: LazyLock<regex::Regex> = LazyLock::new(|| {
            regex::Regex::new(r#"(?m)^\s*[^/\n]*?\btoolchain\s*:\s*"v?(\d+\.\d+\.\d+)""#)
                .expect("pin")
        });
        let selected = PIN
            .captures(&package)
            .and_then(|cap| compiler_version(&cap[1]))
            .or_else(|| {
                let path = super::resolve(
                    &exe,
                    Some(cwd),
                    source
                        .execution_environment
                        .as_ref()
                        .filter(|_| path_known)
                        .map(|e| e.path.as_str()),
                )?;
                let resolved = path.canonicalize().ok()?;
                let dir = resolved.parent()?;
                if dir.parent()?.file_name()? != "toolchains" {
                    return None;
                }
                compiler_version(dir.file_name()?.to_str()?)
            });
        if let Some(v) = selected {
            if rows.iter().any(|row| notice_covers(row, v)) {
                old = Some(v);
            }
        }
    }
    let mut result = result;
    let message = match problem {
        Some(shape) => Some(format!("This Blood project has {shape}. Check it against the published compiler notices before running the command.")),
        None if incomplete && (known("link inside the package store") || known("project-relative linker file") || known("bundled standard library")) =>
            Some("Guard could not determine the Blood project directory to check the published compiler notices. Run the command from the project directory.".to_owned()),
        None => None,
    };
    if let Some(message) = message {
        let prior = result.reason.clone();
        result = raise_notice(result, message.clone(), action, observe);
        if !result.reason.contains(&message) {
            result.reason = format!("{message} {}", result.reason);
        }
        if !prior.is_empty() && !result.reason.contains(&prior) {
            result.reason.push_str(&format!(" {prior}"));
        }
        if result.minimum_action == "review" && result.reason_code == super::FINDING {
            result.reason_code = super::FINDING_WITH_REVIEW.into();
        }
    }
    if let Some(v) = old {
        return hint(result, v);
    }
    result
}
