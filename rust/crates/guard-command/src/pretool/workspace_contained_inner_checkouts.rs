//! Checkouts inside a folder the project's Git ignores.
//!
//! The outer Git answers for its own files only. It calls everything below an
//! ignored folder ignored, also a checkout someone works in there, whose edits
//! and local commits a removal of that folder takes along. So the removal is
//! asked about each checkout it reaches.
//!
//! Package managers keep clean clones in build folders (`.build/checkouts`,
//! `.terraform/modules`, `_deps`). Those hold nothing that a fetch does not
//! bring back, so only a checkout with work of its own counts.

use super::ignore_probe::{lists, IgnoreProbe};
use search::{below, checked_marker};
use std::io::Read;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

/// How much of the record of the last fetch is read.
const FETCHED: usize = 256;
const FETCHED_BYTES: u64 = 64 * 1024;

/// Whether removing `path`, which lies below `root`, takes work that a
/// checkout other than the one at `root` holds.
pub(in super::super) fn lose_work(path: &Path, root: &Path, ignore: &mut IgnoreProbe<'_>) -> bool {
    if !path.starts_with(root) {
        return true;
    }
    let Ok(checkouts) = below(path) else {
        // A partial inventory cannot authorize the outer ignored-path result.
        return true;
    };
    let mut owner = None;
    for folder in path
        .ancestors()
        .skip(1)
        .take_while(|folder| *folder != root)
    {
        let Ok(metadata) = folder.symlink_metadata() else {
            return true;
        };
        if !index_parent_is_directory(&metadata) {
            return true;
        }
        match checked_marker(folder) {
            Ok(true) if owner.is_none() => owner = Some(folder),
            Ok(_) => {}
            Err(_) => return true,
        }
    }
    if owner.is_some_and(|owner| !ignored_by(owner, path, ignore)) {
        return true;
    }
    checkouts
        .iter()
        .any(|checkout| holds_work(checkout, path, ignore))
}

/// Whether removing `relative` from the project at `root` takes only what its
/// Git ignores, and no work of a checkout inside it.
pub(in super::super) fn spare(relative: &str, root: &Path, ignore: &mut IgnoreProbe<'_>) -> bool {
    ignore.ignores(relative) && !lose_work(&root.join(relative), root, ignore)
}

/// Whether the checkout at `owner` tracks nothing in `path` and ignores what
/// is there. A cache that ignores itself is not reported as ignored; Git just
/// lists nothing in it.
fn ignored_by(owner: &Path, path: &Path, ignore: &mut IgnoreProbe<'_>) -> bool {
    let Some(name) = path.strip_prefix(owner).ok().and_then(Path::to_str) else {
        return false;
    };
    // Git lists nothing of its own folder either.
    if Path::new(name).iter().any(|part| part == ".git") {
        return false;
    }
    let either_case = format!(":(literal,icase){name}");
    let literal = format!(":(literal){name}");
    let others = ["ls-files", "--others", "--exclude-standard", "--", &literal];
    ask(owner, &["ls-files", "-z", "--", &either_case], ignore)
        .is_some_and(|listed| !lists(&listed, owner, name))
        && (ask(owner, &["check-ignore", "--", name], ignore).is_some()
            || ask(owner, &others, ignore).is_some_and(|visible| visible.is_empty()))
}

/// What Git keeps in its folder while an operation waits to be continued.
const PAUSED: [&str; 7] = [
    "BISECT_LOG",
    "CHERRY_PICK_HEAD",
    "MERGE_HEAD",
    "REVERT_HEAD",
    "rebase-apply",
    "rebase-merge",
    "sequencer",
];

/// Whether removing `removed` takes changes, a stash, a paused operation or a
/// commit that nothing outside it holds. A question the checkout's Git does
/// not answer counts as work.
fn holds_work(checkout: &Path, removed: &Path, ignore: &mut IgnoreProbe<'_>) -> bool {
    commits_elsewhere(checkout, removed, ignore) != Some(true)
}

fn commits_elsewhere(
    checkout: &Path,
    removed: &Path,
    ignore: &mut IgnoreProbe<'_>,
) -> Option<bool> {
    let folders = ask(
        checkout,
        &["rev-parse", "--absolute-git-dir", "--git-common-dir"],
        ignore,
    )?;
    let folders = String::from_utf8(folders).ok()?;
    let (own, common) = folders.trim_end().split_once('\n')?;
    let own = std::fs::canonicalize(own.trim_end()).ok()?;
    let common = std::fs::canonicalize(checkout.join(common)).ok()?;
    // Git passes over a `.git` folder it cannot read and answers for the
    // checkout around it.
    let marker = checkout.join(".git");
    if marker.is_dir() && std::fs::canonicalize(marker).ok()? != own {
        return None;
    }
    if PAUSED.iter().any(|name| own.join(name).exists()) || changed(checkout, ignore)? {
        return Some(false);
    }
    // What a fetch or the clone brought in came from somewhere else. A tag
    // says nothing about that: one made here looks like one that was fetched.
    let removed = std::fs::canonicalize(removed).ok()?;
    let mut fetched = fetched(&own);
    fetched.extend(cloned(&own));
    let mut kept = vec!["--not"];
    // A repository that stays keeps its remote branches with it.
    if !common.starts_with(&removed) || remotes_elsewhere(checkout, ignore) {
        kept.push("--remotes");
    }
    kept.extend(fetched.iter().map(String::as_str));
    // A linked worktree or a submodule keeps its branches and stash in a
    // repository that may well stay.
    if common.starts_with(&removed) {
        if !ask(
            checkout,
            &["for-each-ref", "--count=1", "refs/stash"],
            ignore,
        )?
        .is_empty()
            || unkept(checkout, &["--branches"], &kept, ignore)?
        {
            return Some(false);
        }
        // A reset leaves commits that only the log of a branch still names,
        // and a ref can lie outside the branches.
        if unkept(checkout, &["--all", "--reflog"], &kept, ignore)? {
            return Some(false);
        }
    } else {
        kept.extend(["--branches", "--tags"]);
    }
    let detached = ask(checkout, &["symbolic-ref", "--quiet", "HEAD"], ignore).is_none();
    Some(!(detached && unkept(checkout, &["HEAD"], &kept, ignore)?))
}

/// Whether a commit of `from` is on none of the revisions in `kept`.
fn unkept(
    checkout: &Path,
    from: &[&str],
    kept: &[&str],
    ignore: &mut IgnoreProbe<'_>,
) -> Option<bool> {
    let mut query = vec!["rev-list", "--ignore-missing", "--max-count=1"];
    query.extend(from);
    query.extend(kept);
    ask(checkout, &query, ignore).map(|commit| !commit.is_empty())
}

/// Whether a file differs from what the checkout last committed.
fn changed(checkout: &Path, ignore: &mut IgnoreProbe<'_>) -> Option<bool> {
    // Git would run its own status in a submodule, whose settings nothing has
    // read; the search finds a submodule too and asks it here. Without its
    // filter a rewritten large file counts as changed, and nothing starts.
    let status = [
        "--no-optional-locks",
        "-c",
        "filter.lfs.clean=",
        "-c",
        "filter.lfs.process=",
        "-c",
        "filter.lfs.required=false",
        "status",
        "--porcelain",
        "--untracked-files=normal",
        "--ignore-submodules=dirty",
    ];
    if !ask(checkout, &status, ignore)?.is_empty() {
        return Some(true);
    }
    // Status does not look at a file the index marks as assumed unchanged
    // (a small letter) or left out of the worktree (`S`).
    let marks = ask(checkout, &["ls-files", "-v", "-z"], ignore)?;
    Some(marked_work(&marks, |name| {
        index_path_metadata(checkout, name)
    }))
}

/// A malformed hidden index entry cannot prove that the worktree is empty.
/// Preserve the sparse-checkout omission only when the path is known absent.
fn marked_work(marks: &[u8], mut inspect: impl FnMut(&Path) -> std::io::Result<()>) -> bool {
    if marks.is_empty() {
        return false;
    }
    let Some(marks) = marks.strip_suffix(b"\0") else {
        return true;
    };
    if marks.split(|byte| *byte == 0).any(|entry| entry.is_empty()) {
        return true;
    }
    marks.split(|byte| *byte == 0).any(|entry| {
        let Some((&mark, name)) = entry.split_first() else {
            return true;
        };
        let Some(name) = name.strip_prefix(b" ") else {
            return true;
        };
        if !mark.is_ascii_alphabetic() || name.is_empty() {
            return true;
        }
        if !mark.is_ascii_lowercase() && mark != b'S' {
            return false;
        }
        let Ok(name) = std::str::from_utf8(name) else {
            return true;
        };
        let relative = Path::new(name);
        if name.split('/').any(|part| matches!(part, "" | "." | ".."))
            || !relative
                .components()
                .all(|part| matches!(part, std::path::Component::Normal(_)))
            || (cfg!(windows) && name.contains('\\'))
        {
            return true;
        }
        if mark != b'S' {
            return true;
        }
        match inspect(relative) {
            Ok(()) => true,
            Err(error) => error.kind() != std::io::ErrorKind::NotFound,
        }
    })
}

/// Do not follow an index-hidden path through a symlink or reparse directory.
/// A missing component is an omission; other errors are not an absence proof.
fn index_path_metadata(checkout: &Path, relative: &Path) -> std::io::Result<()> {
    let base = checkout
        .symlink_metadata()
        .map_err(|_| std::io::Error::other("unproven index checkout"))?;
    if !index_parent_is_directory(&base) {
        return Err(std::io::Error::other("unproven index checkout"));
    }
    let mut path = checkout.to_path_buf();
    let mut components = relative.components().peekable();
    while let Some(part) = components.next() {
        let std::path::Component::Normal(name) = part else {
            return Err(std::io::Error::other("invalid index path"));
        };
        path.push(name);
        let metadata = path.symlink_metadata()?;
        if components.peek().is_some() && !index_parent_is_directory(&metadata) {
            return Err(std::io::Error::other("unproven index parent"));
        }
    }
    Ok(())
}

fn index_parent_is_directory(metadata: &std::fs::Metadata) -> bool {
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return false;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // FILE_ATTRIBUTE_REPARSE_POINT includes junctions.
        if metadata.file_attributes() & 0x400 != 0 {
            return false;
        }
    }
    true
}

/// Whether every remote of `checkout` names another machine. The branches of
/// one on this machine may have their only other copy in the removed folder.
/// SwiftPM clones from a mirror in the same folder; a mirror holds what its own
/// remote has.
fn remotes_elsewhere(checkout: &Path, ignore: &mut IgnoreProbe<'_>) -> bool {
    remotes(checkout, "url", ignore).is_some_and(|sources| {
        sources.iter().all(|source| {
            let mirror = Path::new(source);
            elsewhere(source)
                || mirror.is_absolute()
                    && remotes(mirror, "mirror", ignore)
                        .is_some_and(|set| set.iter().all(|value| value == "true"))
                    && remotes(mirror, "url", ignore)
                        .is_some_and(|urls| urls.len() == 1 && elsewhere(&urls[0]))
        })
    })
}

/// What the remotes of `checkout` have set for `name`. None without any.
fn remotes(checkout: &Path, name: &str, ignore: &mut IgnoreProbe<'_>) -> Option<Vec<String>> {
    let pattern = format!(r"^remote\..*\.{name}$");
    let set = ask(
        checkout,
        &["config", "-z", "--get-regexp", &pattern],
        ignore,
    )?;
    let set = String::from_utf8(set).ok()?;
    let values = set
        .split_terminator('\0')
        .map(|entry| Some(entry.split_once('\n')?.1.to_owned()))
        .collect::<Option<Vec<_>>>()?;
    (!values.is_empty()).then_some(values)
}

/// The commits the last fetch brought in from another machine.
fn fetched(git: &Path) -> Vec<String> {
    let mut text = String::new();
    if let Ok(file) = std::fs::File::open(git.join("FETCH_HEAD")) {
        // What is past the limit, or not text, is not counted as fetched.
        let _ = file.take(FETCHED_BYTES).read_to_string(&mut text);
    }
    text.lines()
        .filter_map(|line| {
            // `ID`, whether it is merged, and `branch 'main' of SOURCE`.
            let mut parts = line.splitn(3, '\t');
            let (id, what) = (parts.next()?, parts.nth(1)?);
            elsewhere(what.split_once(" of ").map_or(what, |(_, source)| source)).then_some(id)
        })
        .filter(|id| object_id(id))
        .take(FETCHED)
        .map(str::to_owned)
        .collect()
}

/// The commit a clone started from, as the first line of the log says. A clone
/// of one release has no remote branch that names it. A source on this machine
/// says nothing: it may have moved, or keep its data in the removed folder.
fn cloned(git: &Path) -> Option<String> {
    let mut text = Vec::new();
    std::fs::File::open(git.join("logs/HEAD"))
        .ok()?
        .take(FETCHED_BYTES)
        .read_to_end(&mut text)
        .ok()?;
    let line = text.split(|byte| *byte == b'\n').next()?;
    let line = std::str::from_utf8(line).ok()?;
    let (entry, message) = line.split_once('\t')?;
    let mut ids = entry.split(' ');
    let (before, id) = (ids.next()?, ids.next()?);
    let source = message.strip_prefix("clone: from ")?;
    (before.bytes().all(|b| b == b'0') && object_id(id) && elsewhere(source)).then(|| id.to_owned())
}

/// Whether `source` names another machine: a URL of a kind that Git reads
/// itself, or `host:path`. Git writes a source on this one as a full path or a
/// `file` URL, and a server on this one has a loopback address.
fn elsewhere(source: &str) -> bool {
    const REMOTE: [&str; 6] = ["https", "http", "ssh", "git", "git+ssh", "ssh+git"];
    let Some((scheme, rest)) = source.split_once("://") else {
        // One letter before the colon is a Windows drive, and `name::address`
        // is for a helper program that may read anything.
        return source.split_once(':').is_some_and(|(host, path)| {
            host.len() > 1
                && !host.contains(['/', '\\', '['])
                && !path.starts_with(':')
                && another_host(host)
        });
    };
    REMOTE.iter().any(|kind| scheme.eq_ignore_ascii_case(kind))
        && another_host(rest.split(['/', '\\', '?', '#']).next().unwrap_or(rest))
}

/// Whether `[USER@]HOST[:PORT]` is a host other than this one.
fn another_host(authority: &str) -> bool {
    let host = authority.rsplit('@').next().unwrap_or(authority);
    if let Some(address) = host.strip_prefix('[') {
        let address = address.split(']').next().unwrap_or(address);
        return address.parse::<Ipv6Addr>().is_ok_and(|address| {
            let within = address.to_ipv4().is_some_and(|v4| v4.is_loopback());
            !(address.is_loopback() || address.is_unspecified() || within)
        });
    }
    let host = host.split(':').next().unwrap_or(host).to_ascii_lowercase();
    let host = host.strip_suffix('.').unwrap_or(&host);
    if let Ok(address) = host.parse::<Ipv4Addr>() {
        return !(address.is_loopback() || address.is_unspecified());
    }
    let last = host.rsplit('.').next().unwrap_or(host);
    // `127.1` and `0x7f000001` are addresses too, in a form not read here.
    let number = last.starts_with("0x") || last.bytes().all(|b| b.is_ascii_digit());
    !number && last != "localhost" && !host.contains('%')
}

fn object_id(id: &str) -> bool {
    matches!(id.len(), 40 | 64) && id.bytes().all(|b| b.is_ascii_hexdigit())
}

fn ask(checkout: &Path, query: &[&str], ignore: &mut IgnoreProbe<'_>) -> Option<Vec<u8>> {
    ignore.checkout_output(checkout, query)
}

#[path = "workspace_contained_checkout_search.rs"]
pub(in crate::pretool) mod search;
#[cfg(test)]
use search::{below_with_limits, Incomplete};

#[cfg(test)]
#[path = "workspace_contained_inner_checkouts_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "workspace_contained_inner_checkouts_sources_tests.rs"]
mod sources_tests;

#[cfg(test)]
#[path = "workspace_contained_hidden_index_tests.rs"]
mod hidden_index_tests;

#[cfg(test)]
#[path = "workspace_contained_inventory_limits_tests.rs"]
mod inventory_limits_tests;
