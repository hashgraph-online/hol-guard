//! The system's own links inside the Linux pytest box.
//!
//! The box mounts resolved paths, so a name that is a link is missing there:
//! `/usr/bin/python3`, or `/lib64`, where a program's loader is looked up.
//! Nothing starts without them. A link adds no file to the box: it is made
//! only when it ends at something already mounted.

use super::*;
use std::path::Component;

/// As many links as the kernel follows for one name.
const MAX_LINKS: usize = 40;

/// The system folders every program reads. On many systems `/lib` and `/lib64`
/// are links.
pub(super) const ROOTS: &[&str] = &[
    "/lib",
    "/lib64",
    "/usr/lib",
    "/usr/lib64",
    "/usr/share",
    "/usr/local/lib",
];

pub(super) const FILES: &[&str] = &[
    "/etc/hosts",
    "/etc/ld.so.cache",
    "/etc/nsswitch.conf",
    "/etc/protocols",
    "/etc/resolv.conf",
    "/etc/services",
];

/// The only links the box is given: those a loader is looked up through...
const LINKS: &[&str] = &["/lib", "/lib64", "/usr/lib64"];

/// ...and those in these folders, where a system names its Python.
const LINK_FOLDERS: &[&str] = &["/usr/bin", "/usr/local/bin"];

/// The names whose links a run needs: the loader's, the program the box starts
/// and every other Python the plan grants, such as the one a `pytest` script
/// names. The plan's text tools get none, so the box has no `/bin` or `sh`.
pub(super) fn needed(allowed: &[PathBuf], command: &[String]) -> Vec<PathBuf> {
    let python = |path: &&PathBuf| {
        path.file_name()
            .is_some_and(|name| regex_is_match(&PYTHON_EXECUTABLE_PATTERN, &name.to_string_lossy()))
    };
    LINKS
        .iter()
        .map(PathBuf::from)
        .chain(command.first().map(PathBuf::from))
        .chain(allowed.iter().filter(python).cloned())
        .collect()
}

/// The `--symlink` arguments for every link that `names` lead through.
/// `mounts` are the resolved read-only mounts, and `own` the folders the run
/// may write, whose links are there already.
pub(super) fn arguments(names: &[PathBuf], mounts: &[PathBuf], own: &[&Path]) -> Vec<String> {
    arguments_with(names, mounts, own, &may_be_made)
}

fn arguments_with(
    names: &[PathBuf],
    mounts: &[PathBuf],
    own: &[&Path],
    trusted: &dyn Fn(&Path) -> bool,
) -> Vec<String> {
    // Resolved once, as the mounts are, to be compared with a link's own place.
    let own: Vec<PathBuf> = own
        .iter()
        .filter_map(|folder| resolve_nonstrict(folder).ok())
        .collect();
    let mut made: Vec<(PathBuf, String)> = Vec::new();
    for name in names {
        for link in chain(name, mounts, &own, trusted).unwrap_or_default() {
            if !made.contains(&link) {
                made.push(link);
            }
        }
    }
    made.into_iter()
        .flat_map(|(link, text)| {
            [
                "--symlink".to_owned(),
                text,
                link.to_string_lossy().into_owned(),
            ]
        })
        .collect()
}

/// Every link on the way from `name` to a mounted path that the box lacks, or
/// `None` when one of them may not be made or the way ends elsewhere.
fn chain(
    name: &Path,
    mounts: &[PathBuf],
    own: &[PathBuf],
    trusted: &dyn Fn(&Path) -> bool,
) -> Option<Vec<(PathBuf, String)>> {
    let mounted = |path: &Path| mounts.iter().any(|mount| path_is_within(path, mount));
    // Compared as written: resolving a link here would give the place it leads
    // to, not the place it is in.
    let present = |link: &Path| mounts.iter().chain(own).any(|root| link.starts_with(root));
    let mut links = Vec::new();
    let mut followed = 0;
    let mut here = PathBuf::from("/");
    let mut rest = parts(name)?;
    while let Some(part) = rest.pop() {
        if part == ".." {
            here.pop();
            continue;
        }
        let next = here.join(&part);
        if !next.symlink_metadata().ok()?.is_symlink() {
            here = next;
            continue;
        }
        followed += 1;
        if followed > MAX_LINKS {
            return None;
        }
        let target = std::fs::read_link(&next).ok()?;
        if !present(&next) {
            if !trusted(&next) {
                return None;
            }
            links.push((next, target.to_str()?.to_owned()));
        }
        if target.is_absolute() {
            here = PathBuf::from("/");
        }
        rest.extend(parts(&target)?);
    }
    (mounted(&here) && name.canonicalize().is_ok_and(|end| end == here)).then_some(links)
}

/// The command as the box starts it. A program named through someone's own link
/// folder has no such name in the box, so it is started by the first name on its
/// way that the box has. `allowed` begins with the plan's program: its name, and
/// the file that name led to.
pub(super) fn started(
    command: &[String],
    allowed: &[PathBuf],
    mounts: &[PathBuf],
    own: &[&Path],
) -> Vec<String> {
    let mut command = command.to_vec();
    if let ([program, ..], [launch, file, ..]) = (&mut command[..], allowed) {
        let other = (Path::new(program.as_str()) == launch)
            .then(|| start_name(launch, file, mounts, own, &may_be_made))
            .flatten();
        if let Some(other) = other.as_deref().and_then(Path::to_str) {
            *program = other.to_owned();
        }
    }
    command
}

/// The first name on the way from `launch` to `file` that the box has, when it
/// lacks `launch` itself. `None` keeps the name, and with it the failed start:
/// when the way no longer ends at `file`, and when it passes a virtual
/// environment, whose packages the run would silently miss.
fn start_name(
    launch: &Path,
    file: &Path,
    mounts: &[PathBuf],
    own: &[&Path],
    trusted: &dyn Fn(&Path) -> bool,
) -> Option<PathBuf> {
    let own: Vec<PathBuf> = own
        .iter()
        .filter_map(|folder| resolve_nonstrict(folder).ok())
        .collect();
    let within = |name: &Path, roots: &[PathBuf]| roots.iter().any(|root| name.starts_with(root));
    if within(launch, mounts)
        || within(launch, &own)
        || chain(launch, mounts, &own, trusted).is_some()
        || in_environment(launch)
    {
        return None;
    }
    let names = names_to(launch)?;
    if names.last()? != file {
        return None;
    }
    for name in names {
        // The run may write its own folders, so it is not started from there.
        if !within(&name, &own)
            && chain(&name, mounts, &own, trusted).is_some()
            && name.canonicalize().is_ok_and(|end| end == file)
        {
            return Some(name);
        }
        if in_environment(&name) {
            return None;
        }
    }
    None
}

/// Every name that `name` leads through, each written without a link in its
/// folders before the one it stops at; the file itself is the last.
fn names_to(name: &Path) -> Option<Vec<PathBuf>> {
    let mut names = Vec::new();
    let mut here = PathBuf::from("/");
    let mut rest = parts(name)?;
    while let Some(part) = rest.pop() {
        if part == ".." {
            here.pop();
            continue;
        }
        let next = here.join(&part);
        if !next.symlink_metadata().ok()?.is_symlink() {
            here = next;
            continue;
        }
        if names.len() == MAX_LINKS || rest.iter().any(|part| part == "..") {
            return None;
        }
        names.push(
            rest.iter()
                .rev()
                .fold(next.clone(), |to, part| to.join(part)),
        );
        let target = std::fs::read_link(&next).ok()?;
        if target.is_absolute() {
            here = PathBuf::from("/");
        }
        rest.extend(parts(&target)?);
    }
    names.push(here);
    Some(names)
}

/// Whether `name` is a program of a virtual environment.
fn in_environment(name: &Path) -> bool {
    name.ancestors()
        .skip(1)
        .take(2)
        .any(|folder| folder.join("pyvenv.cfg").symlink_metadata().is_ok())
}

/// The names in `path`, last one first.
fn parts(path: &Path) -> Option<Vec<String>> {
    path.components()
        .rev()
        .filter(|part| !matches!(part, Component::RootDir | Component::CurDir))
        .map(|part| part.as_os_str().to_str().map(str::to_owned))
        .collect()
}

/// Whether the box may be given this link.
fn may_be_made(link: &Path) -> bool {
    let place = LINKS.iter().any(|name| link == Path::new(name))
        || LINK_FOLDERS
            .iter()
            .any(|folder| link.parent() == Some(Path::new(folder)));
    place && system_owned(link)
}

/// Whether only root can change this link: root owns it and every folder above
/// it, and nobody else may write those folders.
fn system_owned(link: &Path) -> bool {
    link.symlink_metadata()
        .is_ok_and(|metadata| metadata.uid() == 0)
        && link.ancestors().skip(1).all(|folder| {
            folder
                .symlink_metadata()
                .is_ok_and(|metadata| metadata.uid() == 0 && metadata.mode() & 0o022 == 0)
        })
}

#[cfg(test)]
#[path = "linux_system_links_tests.rs"]
mod tests;
