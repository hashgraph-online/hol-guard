//! The folders a command names for itself, apart from a `cd`.

/// The folders `git`, `make` or `tar` is told to work in: each chain is walked
/// in order from the command's folder. `None` when a `git` option ahead of the
/// subcommand is not known.
pub(super) fn folders<'a>(program: &str, words: &[&'a str]) -> Option<Vec<Vec<&'a str>>> {
    match program {
        "git" => git_folders(words),
        "tar" => {
            // GNU tar gives `-L` and `-H` a value and BSD tar does not.
            let gnu = tar_folders(words, "CfbFHIKLNTVXg");
            let bsd = tar_folders(words, "CfbFIKNTVXg");
            Some(vec![gnu, bsd])
        }
        _ => Some(vec![make_folders(words)]),
    }
}

/// Whether the long option `name` is `--directory`, which GNU tools also take
/// cut short.
fn names_directory(name: &str) -> bool {
    name.len() >= 2 && "directory".starts_with(name)
}

fn git_folders<'a>(words: &[&'a str]) -> Option<Vec<Vec<&'a str>>> {
    let (mut moves, mut stores) = (Vec::new(), Vec::new());
    let mut words = words.iter().copied();
    while let Some(word) = words.next() {
        let (name, value) = match word.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name, Some(value)),
            _ => (word, None),
        };
        match name {
            // A redirection still here has a target that could not be read, and
            // would hide the options after it.
            _ if name.starts_with(['<', '>', '{']) => return None,
            _ if !name.starts_with('-') => break,
            "-C" => moves.extend(words.next()),
            "--git-dir" | "--work-tree" => stores.extend(value.or_else(|| words.next())),
            "-c" | "--namespace" | "--config-env" | "--attr-source" | "--super-prefix" => {
                if value.is_none() {
                    words.next();
                }
            }
            "-p"
            | "-P"
            | "-h"
            | "-v"
            | "--paginate"
            | "--no-pager"
            | "--no-replace-objects"
            | "--bare"
            | "--literal-pathspecs"
            | "--glob-pathspecs"
            | "--noglob-pathspecs"
            | "--icase-pathspecs"
            | "--no-optional-locks"
            | "--no-lazy-fetch"
            | "--no-advice"
            | "--version"
            | "--help"
            | "--html-path"
            | "--man-path"
            | "--info-path"
            | "--exec-path"
            | "--list-cmds" => {}
            _ => return None,
        }
    }
    // Both stores are read from where every `-C` leads, not from each other.
    let mut chains: Vec<Vec<&str>> = stores
        .into_iter()
        .map(|store| moves.iter().copied().chain([store]).collect())
        .collect();
    chains.push(moves);
    Some(chains)
}

fn tar_folders<'a>(words: &[&'a str], valued: &str) -> Vec<&'a str> {
    let mut found = Vec::new();
    let mut at = 0;
    // The first word may be a bundle without a dash, whose values follow in order.
    if let Some(bundle) = words.first().filter(|word| !word.starts_with('-')) {
        at = 1;
        for letter in bundle.chars() {
            if valued.contains(letter) {
                if letter == 'C' {
                    found.extend(words.get(at));
                }
                at += 1;
            }
        }
    }
    while let Some(word) = words.get(at) {
        at += 1;
        if let Some(long) = word.strip_prefix("--") {
            let (name, value) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (long, None),
            };
            if name == "cd" || names_directory(name) {
                found.extend(value.or_else(|| {
                    at += 1;
                    words.get(at - 1).copied()
                }));
            }
        } else if let Some(cluster) = word.strip_prefix('-') {
            if let Some(index) = cluster.find(|c| valued.contains(c)) {
                let value = &cluster[index + 1..];
                let value = if value.is_empty() {
                    at += 1;
                    words.get(at - 1).copied()
                } else {
                    Some(value)
                };
                if cluster[index..].starts_with('C') {
                    found.extend(value);
                }
            }
        }
    }
    found
}

fn make_folders<'a>(words: &[&'a str]) -> Vec<&'a str> {
    let mut found = Vec::new();
    let mut words = words.iter().copied();
    while let Some(word) = words.next() {
        if let Some(long) = word.strip_prefix("--") {
            match long.split_once('=') {
                Some((name, value)) if names_directory(name) => found.push(value),
                None if names_directory(long) => found.extend(words.next()),
                _ => {}
            }
        } else if let Some(cluster) = word.strip_prefix('-') {
            // These take the rest of the word as their own value.
            if let Some(index) = cluster.find(|c| "CfIoWjlOE".contains(c)) {
                let value = &cluster[index + 1..];
                if cluster[index..].starts_with('C') {
                    found.extend(
                        (!value.is_empty())
                            .then_some(value)
                            .or_else(|| words.next()),
                    );
                }
            }
        }
    }
    found
}

/// The words that open a `find` expression.
const FIND_PRIMARIES: [&str; 40] = [
    "-amin",
    "-anewer",
    "-atime",
    "-cmin",
    "-cnewer",
    "-ctime",
    "-daystart",
    "-delete",
    "-depth",
    "-empty",
    "-exec",
    "-execdir",
    "-executable",
    "-follow",
    "-fstype",
    "-group",
    "-iname",
    "-ipath",
    "-iregex",
    "-maxdepth",
    "-mindepth",
    "-mmin",
    "-mount",
    "-mtime",
    "-name",
    "-newer",
    "-not",
    "-ok",
    "-okdir",
    "-path",
    "-perm",
    "-print",
    "-print0",
    "-prune",
    "-readable",
    "-regex",
    "-size",
    "-type",
    "-user",
    "-xdev",
];

/// The starting points of a `find`. `None` when an option ahead of them is
/// not known, since one of them may be read as its value.
pub(super) fn find_starts<'a>(words: &[&'a str]) -> Option<Vec<&'a str>> {
    // Starting points read from a file cannot be followed.
    if words.contains(&"-files0-from") {
        return None;
    }
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(word) = words.get(at) {
        match *word {
            "-H" | "-L" | "-P" | "-E" | "-X" | "-s" | "-d" | "-x" => at += 1,
            "-D" => at += 2,
            "-f" => {
                found.extend(words.get(at + 1));
                at += 2;
            }
            "--" => {
                at += 1;
                break;
            }
            level
                if level
                    .strip_prefix("-O")
                    .is_some_and(|rest| rest.chars().all(|c| c.is_ascii_digit())) =>
            {
                at += 1;
            }
            _ => break,
        }
    }
    while let Some(word) = words.get(at) {
        if word.starts_with(['-', '!', '(', '\\']) {
            if found.is_empty() && word.starts_with('-') && !FIND_PRIMARIES.contains(word) {
                return None;
            }
            break;
        }
        found.push(*word);
        at += 1;
    }
    Some(found)
}

/// How many entries the search for a link reads before it gives up.
const LINK_SEARCH_ENTRIES: usize = 20_000;

/// Whether `start` is a link or a link lies below it. Also true when that
/// cannot be told: a folder that cannot be read, too many entries, or no time.
pub(super) fn may_hold_a_link(start: &std::path::Path) -> bool {
    let Ok(metadata) = start.symlink_metadata() else {
        return true;
    };
    if !metadata.is_dir() {
        return metadata.is_symlink();
    }
    let mut left = LINK_SEARCH_ENTRIES;
    let mut folders = vec![start.to_path_buf()];
    while let Some(folder) = folders.pop() {
        let Ok(entries) = folder.read_dir() else {
            return true;
        };
        for entry in entries {
            let Some(kind) = entry.as_ref().ok().and_then(|entry| entry.file_type().ok()) else {
                return true;
            };
            if kind.is_symlink() || left == 0 || super::super::super::super::budget::spent() {
                return true;
            }
            left -= 1;
            if let (true, Ok(entry)) = (kind.is_dir(), entry) {
                folders.push(entry.path());
            }
        }
    }
    false
}
