//! Mounts a contained run's overlays, then becomes bubblewrap.
//!
//! Only for a bubblewrap that has no `--overlay` of its own. This process
//! makes a user and a mount namespace, mounts each overlay in a private folder
//! beside its upper layer, gives up every capability for good and executes
//! bubblewrap, which builds the whole box as it does on any other host and
//! binds the mounted folders at their workspace paths. Nothing of the command
//! runs before bubblewrap does, and nothing it runs can gain a right back: the
//! capabilities are gone from every set and new privileges are off.
//!
//! It starts with the rights of the user and only ever holds more inside its
//! own namespace, so a system that denies ordinary users a namespace denies
//! this too, and the sandbox is then unavailable.

pub(crate) use guard_command::restricted_pytest::OVERLAY_BOX_VERB as VERB;
use guard_command::restricted_pytest::{is_overlay_backend, trusted_overlay_backend};

/// Exit code when the box was not started, as bubblewrap reports it.
const START_FAILED: i32 = 1;
/// The most overlays a launch needs: the workspace, and a linked worktree's
/// shared Git folder.
const MAX_OVERLAYS: usize = 2;

pub(crate) fn is_command(arguments: &[String]) -> bool {
    arguments.first().map(String::as_str) == Some(VERB)
}

#[derive(Debug, PartialEq, Eq)]
struct Overlay<'a> {
    lower: &'a str,
    upper: &'a str,
    work: &'a str,
    merged: &'a str,
}

/// `overlay-box (<lower> <upper> <work> <merged>)+ -- <bwrap> <argument>…`.
///
/// Any caller can type this, so it starts bubblewrap from its system path and
/// no other program.
fn parse(arguments: &[String]) -> Option<(Vec<Overlay<'_>>, &[String])> {
    let [verb, rest @ ..] = arguments else {
        return None;
    };
    let mut rest = rest;
    let mut overlays = Vec::new();
    loop {
        match rest {
            [separator, command @ ..] if separator == "--" => {
                let usable = verb == VERB
                    && (1..=MAX_OVERLAYS).contains(&overlays.len())
                    && command
                        .first()
                        .is_some_and(|program| is_overlay_backend(program));
                return usable.then_some((overlays, command));
            }
            [lower, upper, work, merged, more @ ..] => {
                if [lower, upper, work, merged]
                    .iter()
                    .any(|path| !path.starts_with('/'))
                {
                    return None;
                }
                overlays.push(Overlay {
                    lower,
                    upper,
                    work,
                    merged,
                });
                rest = more;
            }
            _ => return None,
        }
    }
}

/// `path` as one overlay option value: the kernel splits options at commas
/// and lower layers at colons.
fn escaped(path: &str) -> String {
    let mut text = String::with_capacity(path.len());
    for character in path.chars() {
        if matches!(character, '\\' | ',' | ':') {
            text.push('\\');
        }
        text.push(character);
    }
    text
}

fn options(overlay: &Overlay) -> String {
    // `userxattr` is what an overlay in a user namespace needs, and what
    // bubblewrap asks for.
    format!(
        "upperdir={},workdir={},lowerdir={},userxattr",
        escaped(overlay.upper),
        escaped(overlay.work),
        escaped(overlay.lower)
    )
}

pub(crate) fn main(arguments: &[String]) -> i32 {
    let reason = match parse(arguments) {
        Some((overlays, command)) => start(&overlays, command),
        None => "invalid overlay request".to_owned(),
    };
    // The backend's own first word, so the sink reads a box that never started.
    crate::runtime_output::stderr_line(format_args!("bwrap: {reason}"));
    START_FAILED
}

#[cfg(not(target_os = "linux"))]
fn start(overlays: &[Overlay], command: &[String]) -> String {
    let _ = (
        overlays.iter().map(options).count(),
        trusted_overlay_backend(&command[0]),
    );
    "an overlay needs Linux".to_owned()
}

/// Returns only when the backend was not started.
#[cfg(target_os = "linux")]
fn start(overlays: &[Overlay], command: &[String]) -> String {
    use std::os::unix::process::CommandExt;

    let Some(backend) = trusted_overlay_backend(&command[0]) else {
        return "it is not a system program that only root can change".to_owned();
    };
    if let Err(reason) = enter_namespace() {
        return format!("Guard could not {reason}");
    }
    if let Err(reason) = overlays.iter().try_for_each(mount) {
        return format!("Guard could not {reason}");
    }
    if crate::restricted_linux_launch::drop_all_capabilities().is_err() {
        return "Guard could not give up its rights".to_owned();
    }
    let error = std::process::Command::new(backend)
        .args(&command[1..])
        .exec();
    format!("could not be started: {error}")
}

/// Enter a user namespace that holds this user alone, and a mount namespace
/// whose mounts reach no other.
#[cfg(target_os = "linux")]
fn enter_namespace() -> Result<(), &'static str> {
    use nix::mount::MsFlags;
    use nix::sched::CloneFlags;

    let (user, group) = (nix::unistd::geteuid(), nix::unistd::getegid());
    nix::sched::unshare(CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNS)
        .map_err(|_| "make a namespace")?;
    let write = |file: &str, text: String| {
        std::fs::write(format!("/proc/self/{file}"), text).map_err(|_| "map its user")
    };
    write("setgroups", "deny".to_owned())?;
    write("uid_map", format!("{user} {user} 1"))?;
    write("gid_map", format!("{group} {group} 1"))?;
    nix::mount::mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REC | MsFlags::MS_PRIVATE,
        None::<&str>,
    )
    .map_err(|_| "keep its mounts private")
}

#[cfg(target_os = "linux")]
fn mount(overlay: &Overlay) -> Result<(), &'static str> {
    use nix::mount::MsFlags;
    use std::os::unix::fs::DirBuilderExt;

    // A folder that is already there is not one this launch made.
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(overlay.merged)
        .map_err(|_| "make the overlay's folder")?;
    nix::mount::mount(
        Some("overlay"),
        overlay.merged,
        Some("overlay"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        Some(options(overlay).as_str()),
    )
    .map_err(|_| "mount the overlay")
}

#[cfg(test)]
#[path = "contained_overlay_box_tests.rs"]
mod tests;
