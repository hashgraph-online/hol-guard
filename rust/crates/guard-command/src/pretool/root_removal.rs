//! Recursive forced removal of a root: the filesystem root, a top-level or
//! system directory, a home directory, or a direct child of a home.
//!
//! Removing a deeper path, such as a build directory inside a project, is not
//! this hard floor; the ordinary review decides it and an approval applies.

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::{Captures, Regex};

use super::executable_basename;

/// `-exec rm -rf {} \;` up to the escaped `;`, with no other command between.
static FIND_TERMINATOR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(\s-(?:exec|execdir|ok|okdir)\s[^;|&\n()`]*\{\}[ \t]+)\\;")
        .expect("static find terminator pattern")
});

/// `command` with the `\;` that ends a `find -exec` written as a bare `;`.
/// The check below reads every `\` as a path separator, so the terminator would
/// otherwise count as one more target, `/`, and the removal of what `find`
/// found as the removal of the filesystem root. A search through a root keeps
/// the terminator, and with it that answer.
pub(super) fn without_find_terminator(command: &str) -> Cow<'_, str> {
    FIND_TERMINATOR.replace_all(command, |found: &Captures<'_>| {
        if may_search_a_root(&command[..found.get(0).map_or(0, |whole| whole.start())]) {
            found[0].to_owned()
        } else {
            format!("{};", &found[1])
        }
    })
}

/// Tests that leave `find` only some of what it walks over.
const NARROWING_TESTS: [&str; 7] = [
    "-name",
    "-iname",
    "-path",
    "-ipath",
    "-wholename",
    "-regex",
    "-iregex",
];

/// Whether a `find` in `before`, the text up to its `-exec`, may walk a root:
/// one it names, or the folder a `cd` moved to when no test narrows it. Text
/// that shows no `find` counts as one that may.
fn may_search_a_root(before: &str) -> bool {
    // A grouping `\(` ends the folders; it is no path.
    let text = super::normalized_haystack(&before.replace(r"\(", " -group "))
        .replace("${home}", "$home")
        .replace(['"', '\''], "");
    let words: Vec<&str> = text
        .split(|letter: char| letter.is_ascii_whitespace() || "();|&`".contains(letter))
        .filter(|word| !word.is_empty())
        .collect();
    let in_a_root = words.windows(2).any(|pair| {
        matches!(executable_basename(pair[0]), "cd" | "pushd") && is_root_target(pair[1])
    });
    let mut searches = words
        .iter()
        .enumerate()
        .filter(|(_, word)| matches!(executable_basename(word), "find" | "gfind"))
        .map(|(index, _)| &words[index + 1..])
        .peekable();
    searches.peek().is_none()
        || searches.any(|rest| {
            let mut rest = rest;
            while let [option, after @ ..] = rest {
                rest = match *option {
                    "-h" | "-l" | "-p" => after,
                    "-d" => after.get(1..).unwrap_or_default(),
                    "--" => {
                        rest = after;
                        break;
                    }
                    other if other.starts_with("-o") && other != "-o" && other != "-ok" => after,
                    _ => break,
                };
            }
            let narrowed = rest.windows(2).any(|pair| {
                NARROWING_TESTS.contains(&pair[0])
                    && pair[1].contains(|letter: char| letter.is_alphanumeric())
            });
            let mut folders = rest
                .iter()
                .take_while(|word| !word.starts_with('-') && **word != "!");
            (in_a_root && !narrowed)
                || folders.any(|folder| {
                    is_root_target(folder) || folder.split('/').any(|part| part == "..")
                })
        })
}

const SYSTEM_DIRECTORIES: [&str; 15] = [
    "applications",
    "bin",
    "boot",
    "dev",
    "etc",
    "lib",
    "library",
    "opt",
    "private",
    "proc",
    "sbin",
    "sys",
    "system",
    "usr",
    "var",
];

/// Whether any command in `lowered` (lowercase text with `/` separators)
/// runs `rm -rf` on a root, including a relative target such as `*` or `.`
/// after a `cd` into one.
pub(super) fn removes_a_root(lowered: &str) -> bool {
    let mut cwd: Option<String> = None;
    lowered
        .replace("${home}", "$home")
        .split([';', '|', '&', '\n', '(', ')', '`'])
        .any(|segment| segment_removes_a_root(segment, &mut cwd))
}

/// Whether `target` names a path from the root or a home rather than from
/// the working directory.
fn is_anchored(target: &str) -> bool {
    target.starts_with(['/', '~'])
        || target.starts_with("$home")
        || matches!(target.as_bytes(), [letter, b':', ..] if letter.is_ascii_alphabetic())
}

/// The directory a `cd` or `pushd` in `words` moves to, joined to the one a
/// previous `cd` set; `None` once it is unknown.
fn changed_directory(words: &[String], cwd: Option<&str>) -> Option<String> {
    let target = words[1..]
        .iter()
        .find(|word| !word.starts_with('-') || word.as_str() == "-");
    match target.map(String::as_str) {
        None => Some("~".to_owned()),
        Some("-") => None,
        Some(target) if is_anchored(target) => Some(target.to_owned()),
        Some(target) => cwd.map(|directory| format!("{directory}/{target}")),
    }
}

fn segment_removes_a_root(segment: &str, cwd: &mut Option<String>) -> bool {
    let words: Vec<String> = segment
        .split_ascii_whitespace()
        .map(|word| word.replace(['"', '\''], ""))
        .collect();
    if words
        .first()
        .is_some_and(|word| matches!(executable_basename(word), "cd" | "pushd"))
    {
        *cwd = changed_directory(&words, cwd.as_deref());
        return false;
    }
    let Some(start) = words
        .iter()
        .position(|word| executable_basename(word) == "rm")
    else {
        return false;
    };
    let (mut recursive, mut force, mut options_ended) = (false, false, false);
    let mut targets = Vec::new();
    for word in &words[start + 1..] {
        if options_ended || !word.starts_with('-') || word == "-" {
            targets.push(word.as_str());
        } else if word == "--" {
            options_ended = true;
        } else if let Some(long) = word.strip_prefix("--") {
            recursive |= !long.is_empty() && "recursive".starts_with(long);
            force |= !long.is_empty() && "force".starts_with(long);
        } else {
            recursive |= word.contains('r');
            force |= word.contains('f');
        }
    }
    recursive
        && force
        && targets.into_iter().any(|target| match cwd.as_deref() {
            Some(directory) if !is_anchored(target) => {
                is_root_target(&format!("{directory}/{target}"))
            }
            _ => is_root_target(target),
        })
}

/// `~`, `$home`, `~user`, `/`, `/usr`, `/users/name`, `~/documents` or a
/// glob over one of them.
fn is_root_target(target: &str) -> bool {
    let (home, rest) = if let Some(rest) = target.strip_prefix('~') {
        if !rest.is_empty() && !rest.starts_with('/') {
            // `~user` names another home directory.
            return true;
        }
        (true, rest)
    } else if let Some(rest) = target.strip_prefix("$home") {
        if !rest.is_empty() && !rest.starts_with('/') {
            // A longer variable name, such as `$homework`.
            return false;
        }
        (true, rest)
    } else {
        let rest = match target.as_bytes() {
            [letter, b':', ..] if letter.is_ascii_alphabetic() => &target[2..],
            _ => target,
        };
        if !rest.starts_with('/') {
            return false;
        }
        (false, rest)
    };
    let mut components: Vec<&str> = Vec::new();
    for component in rest.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                components.pop();
            }
            // A glob removes everything at its level, as its parent would.
            glob if glob.contains(['*', '?', '[']) => break,
            name => components.push(name),
        }
    }
    let depth = components.len();
    if home {
        return depth <= 1;
    }
    match components.first() {
        None => true,
        Some(&"users" | &"home") => depth <= 3,
        Some(&"root") => depth <= 2,
        Some(top) if SYSTEM_DIRECTORIES.contains(top) => depth <= 2,
        Some(_) => depth <= 1,
    }
}

#[cfg(test)]
mod tests {
    use super::removes_a_root;

    #[test]
    fn the_end_of_a_find_action_is_no_root() {
        for command in [
            r"find . -type d -name __pycache__ -exec rm -rf {} \;",
            r"find . -name build -execdir rm -rf {} \; 2>/dev/null",
            r"find a -exec rm -rf {} \; ; find b -exec rm -rf {} \;",
            r"find -- build -exec rm -rf {} \;",
        ] {
            assert!(!crate::pretool::removes_a_root(command), "{command}");
        }
        for command in [
            r"find -L src \( -name a -o -name b \) -exec rm -rf {} \;",
            r"cd ~/projects && find . -name .pytest_cache -exec rm -rf {} \;",
            r"find ~/projects/app/build -mindepth 1 -exec rm -rf {} \;",
        ] {
            assert!(!crate::pretool::removes_a_root(command), "{command}");
        }
        // The folders `find` walks are what such a removal removes.
        for command in [
            r"find / -exec rm -rf --no-preserve-root {} \;",
            r"find / -name find -exec rm -rf {} \;",
            r"find -- /usr -maxdepth 0 -exec rm -rf {} \;",
            r"find -L -- / -exec rm -rf {} \;",
            r"sudo find -L /usr -type d -exec rm -rf {} \;",
            r#"find "$HOME" -mindepth 1 -exec rm -rf {} \;"#,
            r"find ${HOME} \( -type d -o -type f \) -exec rm -rf {} \;",
            r"find build ~ -exec rm -rf {} \;",
            r"find . / -name x -exec rm -rf {} \;",
            r"cd /usr/local && find . -exec rm -rf {} \;",
            r"cd /usr/local && find . -name '*' -exec rm -rf {} \;",
            r"cd ~/projects/app && find ../.. -exec rm -rf {} \;",
        ] {
            assert!(crate::pretool::removes_a_root(command), "{command}");
        }
        for command in [
            r"find . -name x -exec rm -rf / {} \;",
            r"find . -name x -exec rm -rf {} / \;",
            r"find . -name x -exec rm -rf {} \",
            r"find . -name x -exec echo {} \; ; rm -rf \;",
            r"find . -name x -exec rm -rf {} \; ; rm -rf /",
            r"rm -rf {} \;",
            r"rm -rf {} /;",
            r"rm -rf \",
        ] {
            assert!(crate::pretool::removes_a_root(command), "{command}");
        }
    }

    #[test]
    fn roots_homes_and_system_directories_are_roots() {
        for command in [
            "rm -rf /",
            "rm -rf /*",
            "rm -fr -- /",
            "rm -r -f /",
            "rm --recursive --force /",
            "rm -rf --no-preserve-root /",
            "sudo rm -rf /usr",
            "rm -rf /usr/local",
            "rm -rf /tmp",
            "rm -rf ~",
            "rm -rf ~/",
            "rm -rf ~/*",
            "rm -rf ~/documents",
            "rm -rf ~other",
            "rm -rf $home",
            "rm -rf \"$home\"/",
            "rm -rf ${home}/projects",
            "rm -rf /users/someone",
            "rm -rf /users/someone/projects",
            "rm -rf /home/someone/*",
            "rm -rf /root/.ssh",
            "rm -rf /users/someone/projects/app/../..",
            "rm -rf c:/",
            "rm -rf c:/windows",
            "bash -c 'cd /tmp; rm -rf /'",
            "rm -rf build && rm -rf /etc",
            "cd / && rm -rf *",
            "cd ~; rm -rf .",
            "cd /usr; rm -rf -- *",
            "cd; rm -rf ./*",
            "cd /users/someone/projects && rm -rf ../..",
            "cd /usr && cd local && rm -rf *",
        ] {
            assert!(removes_a_root(command), "{command}");
        }
    }

    #[test]
    fn paths_inside_a_project_are_not_roots() {
        for command in [
            "rm -rf /users/someone/projects/app/node_modules",
            "rm -rf /home/someone/work/app/dist",
            "rm -rf ~/projects/app/build",
            "rm -rf $home/projects/app/.cache",
            "rm -rf /tmp/build-output",
            "rm -rf /private/tmp/scratch",
            "rm -rf node_modules",
            "rm -rf ./dist /users/someone/projects/app/coverage",
            "rm -rf build && cat /etc/hosts",
            "rm -rf build; ls /",
            "rm -f /",
            "rm -r ~/projects",
            "rm -rf $homework",
            "echo rm -rf",
            "cd ~/projects/app && rm -rf build",
            "cd /users/someone/projects/app && rm -rf node_modules dist",
            "cd build && rm -rf *",
            "cd - && rm -rf *",
        ] {
            assert!(!removes_a_root(command), "{command}");
        }
    }
}
