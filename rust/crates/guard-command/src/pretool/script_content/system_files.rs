//! Inline programs that name a system file.
//!
//! The workspace sandbox withholds the home directory and the network, but a
//! contained program can still read most system files: account and group
//! databases, kernel and process state, system logs and package state. A
//! program whose own source names one of those files (`open('/etc/passwd')`,
//! `open('/root/.bashrc', 'a')`) is asking for exactly what containment does
//! not take away, so its review is kept. Only inline source and programs fed
//! on standard input are read here; a script file keeps its own route.

use std::sync::LazyLock;

use regex::Regex;

use super::destructive_git::without_comments;
use super::{assess_programs, sent_model, PathContext};
use crate::CanonicalCommandV1;
use guard_contracts::PreToolResultV1;

/// A quoted absolute path, in single, double or backtick quotes. It is
/// resolved before its root is judged, so `/./etc/passwd` and
/// `/tmp/../etc/passwd` are read as the file they open.
static ABSOLUTE_PATH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"["'`](/[^"'`\s]*)["'`]"#).unwrap());

/// A resolved path under a system root.
static SYSTEM_ROOT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^/(?:private/)?(?:etc|root|proc|sys|boot|var|usr)(?:/|$)").unwrap()
});

/// Prefixes under the system roots that hold programs, libraries and scratch
/// space rather than system state. A path below one of them is not a system
/// file for this check.
const NOT_SYSTEM_STATE: &[&str] = &[
    "/var/folders/",
    "/var/tmp/",
    "/private/var/folders/",
    "/private/var/tmp/",
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/lib/",
    "/usr/libexec/",
    "/usr/include/",
    "/usr/local/",
];

/// `path` with `.` and `..` components resolved, as the kernel would resolve
/// them before following any link.
pub(super) fn lexical(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    format!("/{}", parts.join("/"))
}

/// Whether `code` names a system file by a literal path.
pub(super) fn names_system_file(code: &str) -> bool {
    names_system_file_outside(code, None)
}

/// Roots whose directories hold kernel, device, boot or account state. A
/// working directory below one of them is never read as a checkout.
static STATE_ROOT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^/(?:private/)?(?:etc|proc|sys|boot|dev)(?:/|$)").unwrap());

/// The directory the program runs in, when a literal path below it can be
/// read as the relative path it spells. It must be a plain absolute path at
/// least two directories below the root, with no hidden directory in it, not
/// the home directory and not below a kernel, device, boot or account root.
/// A checkout such as `/root/src/app` qualifies; `/root`, `/root/.ssh`,
/// `/etc/cron.d` and the home directory never do.
fn local_root<'a>(cwd: Option<&'a str>, home_dir: Option<&str>) -> Option<&'a str> {
    let cwd = cwd?;
    let parts: Vec<&str> = cwd.split('/').skip(1).collect();
    let plain = cwd.starts_with('/')
        && parts
            .iter()
            .all(|part| !part.is_empty() && !part.starts_with('.'));
    let home = home_dir.is_some_and(|home| home.trim_end_matches('/') == cwd);
    (plain && parts.len() >= 2 && !home && !STATE_ROOT.is_match(cwd)).then_some(cwd)
}

/// Whether `code` names a system file by a literal path that does not lie
/// inside `local`. A path inside the directory the program runs in is the
/// same file its relative spelling names, and that spelling is never read as
/// a system file, so a checkout under `/root` is not system state merely
/// because of where it was cloned. The path is resolved first, so
/// `<local>/../.bashrc` is still judged as the file it opens.
fn names_system_file_outside(code: &str, local: Option<&str>) -> bool {
    ABSOLUTE_PATH.captures_iter(code).any(|captures| {
        let path = &lexical(&captures[1]);
        let path = path.as_str();
        let inside = local.is_some_and(|local| {
            path == local
                || path
                    .strip_prefix(local)
                    .is_some_and(|rest| rest.starts_with('/'))
        });
        !inside
            && SYSTEM_ROOT.is_match(path)
            && !matches!(path, "/usr" | "/var" | "/private/var")
            && !NOT_SYSTEM_STATE.iter().any(|prefix| {
                // `/var/tmp/` resolves to `/var/tmp`: the directory itself
                // is as much scratch space as anything below it.
                path.starts_with(prefix) || path == prefix.trim_end_matches('/')
            })
    })
}

fn programs_name_system_file(model: &CanonicalCommandV1, context: PathContext<'_>) -> bool {
    let local = local_root(context.cwd, context.home_dir);
    let modeled = assess_programs(model, context, false).iter().any(|found| {
        found.sources.iter().any(|source| match found.language {
            Some(language) => names_system_file_outside(&without_comments(language, source), local),
            None => names_system_file_outside(source, local),
        })
    });
    modeled
        || super::destructive_git::other_inline_sources(model, context)
            .iter()
            .any(|source| names_system_file_outside(source, local))
}

/// Whether an inline program the POSIX shell text `command` launches names a
/// system file, for a caller that judges a projection with the program's
/// heredoc or input redirect removed.
pub(in crate::pretool) fn text_names_system_file(command: &str, context: PathContext<'_>) -> bool {
    crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "guard-shell".to_owned(),
    })
    .is_ok_and(|model| programs_name_system_file(&model, context))
}

/// Keeps the review of a command whose inline program names a system file.
pub(in crate::pretool) fn keeps_system_file_review(
    result: &mut PreToolResultV1,
    model: &CanonicalCommandV1,
    command_text: Option<&str>,
    context: PathContext<'_>,
) -> bool {
    let named = |model: &CanonicalCommandV1| programs_name_system_file(model, context);
    if !named(model) && !sent_model(model, command_text).is_some_and(|sent| named(&sent)) {
        return false;
    }
    result.reason = concat!(
        "HOL Guard needs your review because this program reads or changes a ",
        "system file, which Guard's sandbox does not hide."
    )
    .into();
    true
}

#[cfg(test)]
#[path = "system_files_tests.rs"]
mod tests;
