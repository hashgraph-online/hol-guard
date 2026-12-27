//! Python reading its program from a heredoc on standard input.

use std::borrow::Cow;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

/// A bare `timeout DURATION` right before a Python command.
static PYTHON_TIMEOUT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(^|[\s;&|(])timeout +[0-9]+[smh]? +(python3?(?:[\s<>&|;)]|$))")
        .expect("valid regex")
});

/// Interpreters whose standard-input program is a heredoc this module reads:
/// `python` or `python3`, optionally after a bare `timeout DURATION`, with
/// flags that only take away what Python loads, writes or prints, and an
/// optional `-` naming standard input. `-I` drops the `PYTHON*` environment,
/// the user's site directory and the current directory from the import path;
/// `-B` stops bytecode writes; `-O` and `-OO` strip assertions and
/// docstrings; `-u` unbuffers output and `-q` drops the banner. A `-W`
/// warning filter names an action and at most a built-in category, which
/// Python looks up without importing anything. A bare `timeout` only stops
/// the program late. None of them changes which program runs or what it can
/// reach.
pub(super) fn heredoc_python(command: &str) -> bool {
    let mut words = command.split(' ').peekable();
    if words.peek() == Some(&"timeout") {
        words.next();
        let duration = words.next().unwrap_or_default();
        let digits = duration.strip_suffix(['s', 'm', 'h']).unwrap_or(duration);
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return false;
        }
    }
    if !matches!(words.next(), Some("python" | "python3")) {
        return false;
    }
    let mut seen: Vec<&str> = Vec::new();
    while let Some(word) = words.next() {
        if word == "-" {
            return words.next().is_none();
        }
        if word == "-W" {
            if seen.contains(&word) || !warning_filter(words.next().unwrap_or_default()) {
                return false;
            }
            seen.push(word);
            continue;
        }
        if !QUIET_FLAGS.contains(&word) || seen.contains(&word) {
            return false;
        }
        seen.push(word);
    }
    true
}

/// Python flags that only take away what the interpreter loads, writes or
/// prints.
pub(super) const QUIET_FLAGS: &[&str] = &["-I", "-B", "-O", "-OO", "-u", "-q"];

/// Python's built-in warning categories, which a `-W` filter names without
/// importing a module.
const WARNING_CATEGORIES: &[&str] = &[
    "Warning",
    "UserWarning",
    "DeprecationWarning",
    "PendingDeprecationWarning",
    "SyntaxWarning",
    "RuntimeWarning",
    "FutureWarning",
    "ImportWarning",
    "UnicodeWarning",
    "BytesWarning",
    "ResourceWarning",
    "EncodingWarning",
];

/// A `-W` value of an action alone or an action and one of the built-in
/// warning categories (`error::DeprecationWarning`). A dotted category would make
/// Python import its module, and a message or module pattern is kept out so
/// the value stays this plain shape.
fn warning_filter(value: &str) -> bool {
    let mut fields = value.split(':');
    let action = fields.next().unwrap_or_default();
    let message = fields.next().unwrap_or_default();
    let category = fields.next().unwrap_or_default();
    matches!(
        action,
        "default" | "error" | "ignore" | "always" | "module" | "once"
    ) && message.is_empty()
        && (category.is_empty() || WARNING_CATEGORIES.contains(&category))
        && fields.next().is_none()
}

/// Whether `command`, the whole simple command a heredoc feeds, is Python
/// reading its program from standard input. With no script operand Python
/// reads it from standard input whether or not it is named as `-`.
pub(crate) fn python_stdin(command: &str) -> bool {
    heredoc_python(command)
}

/// `command` without one leading `PYTHONPATH=` setting that names only
/// directories inside the working directory (`PYTHONPATH=src`,
/// `PYTHONPATH=.:lib`, or an absolute path below `workspace` when the caller
/// knows it), or `command` as written. Such a setting only adds workspace
/// directories to the import path, as `sys.path.insert(0, 'src')` in the
/// program would, so the workspace sandbox reads it the same way. A home
/// path, an absolute path elsewhere, a climb out with `..`, an expansion or
/// a quote keeps the setting in place.
pub(crate) fn without_local_pythonpath<'a>(command: &'a str, workspace: Option<&Path>) -> &'a str {
    local_pythonpath(command, workspace).map_or(command, |(_, program)| program)
}

/// The directories of one leading local `PYTHONPATH=` setting, as
/// `without_local_pythonpath` accepts it, and the command after it. The
/// checks that read what a program imports search these directories too.
pub(crate) fn local_pythonpath<'a>(
    command: &'a str,
    workspace: Option<&Path>,
) -> Option<(Vec<&'a str>, &'a str)> {
    let (value, program) = command
        .strip_prefix("PYTHONPATH=")
        .and_then(|rest| rest.split_once(' '))?;
    let plain = |entry: &str| {
        !entry.is_empty()
            && !entry.starts_with('-')
            && entry
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "/._-+@".contains(c))
            && entry.split('/').all(|part| part != "..")
    };
    let local = |entry: &str| {
        // A relative entry resolves against the working directory, and a link
        // there can still lead out of it (`escape -> ../outside`), so it is
        // checked once links are resolved, like an absolute one.
        plain(entry)
            && match workspace {
                Some(root) => below(&root.join(entry), root),
                None => !entry.starts_with('/'),
            }
    };
    // The setting's own inherited value (`src:$PYTHONPATH`) is what the
    // program runs with when the setting is left out, so it adds nothing to
    // read. When it is unset the entry is empty, which Python reads as the
    // working directory, so it is read as `.`.
    let entries: Vec<&str> = value
        .split(':')
        .map(|entry| match entry {
            "$PYTHONPATH" | "${PYTHONPATH}" => ".",
            entry => entry,
        })
        .collect();
    entries
        .iter()
        .all(|entry| local(entry))
        .then(|| (entries, program.trim_start()))
}

/// `command` with each `$PYTHONPATH` entry of its leading `PYTHONPATH=`
/// setting written as `.`, the directory Python reads an empty entry as, or
/// `None` when it has none. The parser models only a literal setting, so the
/// sandbox reads the shape of `PYTHONPATH=src:$PYTHONPATH python3 -m pytest`
/// from this text; the raw text still runs, and the sandbox bounds whatever
/// the inherited value names, as it does for the program without the setting.
pub(crate) fn literal_inherited_pythonpath(command: &str) -> Option<String> {
    let (value, program) = command
        .strip_prefix("PYTHONPATH=")
        .and_then(|rest| rest.split_once(' '))?;
    let mut inherited = false;
    let entries: Vec<&str> = value
        .split(':')
        .map(|entry| match entry {
            "$PYTHONPATH" | "${PYTHONPATH}" => {
                inherited = true;
                "."
            }
            entry => entry,
        })
        .collect();
    inherited.then(|| format!("PYTHONPATH={} {program}", entries.join(":")))
}

/// Whether the directory `entry` (absolute, or joined to `workspace`) is
/// `workspace` or below it, both as written and once links are resolved. A
/// directory that does not exist yet counts by its nearest existing parent,
/// so a missing name below a link that leads out stays outside.
fn below(entry: &Path, workspace: &Path) -> bool {
    let Ok(root) = std::fs::canonicalize(workspace) else {
        return false;
    };
    let written = entry.starts_with(workspace) || entry.starts_with(&root);
    written && resolved_parent(entry).is_some_and(|resolved| resolved.starts_with(&root))
}

/// `entry` with its links resolved, or its nearest existing parent's when
/// `entry` does not exist. `None` when something on the way exists but
/// cannot be resolved, such as a broken link.
fn resolved_parent(entry: &Path) -> Option<std::path::PathBuf> {
    let mut current = entry;
    loop {
        if current.symlink_metadata().is_ok() {
            return std::fs::canonicalize(current).ok();
        }
        current = current.parent()?;
    }
}

/// `command` with each bare `timeout DURATION` before Python removed. The
/// checks that read what a fed program does see through no wrapper, so they
/// read this text as well as the command as sent: a `timeout` prefix only
/// stops the program late and must not hide what the program does.
pub(crate) fn without_python_timeouts(command: &str) -> Cow<'_, str> {
    PYTHON_TIMEOUT.replace_all(command, "$1$2")
}

#[cfg(test)]
mod tests {
    use super::{
        literal_inherited_pythonpath, python_stdin, without_local_pythonpath,
        without_python_timeouts,
    };

    #[test]
    fn an_inherited_pythonpath_reads_as_the_working_directory() {
        assert_eq!(
            literal_inherited_pythonpath("PYTHONPATH=src:$PYTHONPATH python3 -m pytest").as_deref(),
            Some("PYTHONPATH=src:. python3 -m pytest")
        );
        assert_eq!(
            literal_inherited_pythonpath("PYTHONPATH=${PYTHONPATH}:src python3").as_deref(),
            Some("PYTHONPATH=.:src python3")
        );
        for command in [
            "PYTHONPATH=src python3",
            "PYTHONPATH=src:$HOME python3",
            "LC_ALL=C PYTHONPATH=src:$PYTHONPATH python3",
        ] {
            assert_eq!(literal_inherited_pythonpath(command), None, "{command}");
        }
    }

    #[test]
    fn a_local_pythonpath_is_peeled_and_any_other_kept() {
        for (command, peeled) in [
            ("PYTHONPATH=src python3 -", "python3 -"),
            ("PYTHONPATH=.:lib/py python3", "python3"),
            ("PYTHONPATH=.venv-tools/site python -u -", "python -u -"),
            ("PYTHONPATH=src:$PYTHONPATH python3 -", "python3 -"),
            ("PYTHONPATH=${PYTHONPATH}:src python3", "python3"),
        ] {
            assert_eq!(without_local_pythonpath(command, None), peeled, "{command}");
        }
        for command in [
            "PYTHONPATH=/opt/lib python3 -",
            "PYTHONPATH=../lib python3 -",
            "PYTHONPATH=src/../.. python3 -",
            "PYTHONPATH=~/lib python3 -",
            "PYTHONPATH=$HOME/lib python3 -",
            "PYTHONPATH=src:$NODE_PATH python3 -",
            "PYTHONPATH=src:$PYTHONPATH/x python3 -",
            "PYTHONPATH='src' python3 -",
            "PYTHONPATH=src: python3 -",
            "PYTHONPATH= python3 -",
            "PYTHONPATH=-m python3 -",
            "PYTHONPATH=src",
            "PYTHONHOME=src python3 -",
        ] {
            assert_eq!(
                without_local_pythonpath(command, None),
                command,
                "{command}"
            );
        }
    }

    #[test]
    fn an_absolute_pythonpath_is_peeled_only_inside_the_workspace() {
        let root = tempfile::tempdir().unwrap();
        let workspace = root.path().join("ws");
        std::fs::create_dir_all(workspace.join("src")).unwrap();
        std::fs::create_dir_all(root.path().join("other")).unwrap();
        let ws = workspace.display();
        let inside = format!("PYTHONPATH={ws}/src:{ws} python3 -");
        // A Windows drive holds the `:` that separates two entries, so an
        // absolute entry is never read as one folder there and stays.
        let peeled = |command: &str| {
            if cfg!(windows) {
                command.to_owned()
            } else {
                "python3 -".to_owned()
            }
        };
        assert_eq!(
            without_local_pythonpath(&inside, Some(&workspace)),
            peeled(&inside)
        );
        assert_eq!(without_local_pythonpath(&inside, None), inside);
        let not_yet = format!("PYTHONPATH={ws}/build/lib python3 -");
        assert_eq!(
            without_local_pythonpath(&not_yet, Some(&workspace)),
            peeled(&not_yet)
        );
        let outside = root.path().join("other");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, workspace.join("link")).unwrap();
        let mut kept = vec![
            format!("PYTHONPATH={} python3 -", outside.display()),
            format!("PYTHONPATH={ws}/../other python3 -"),
            format!("PYTHONPATH={ws}x python3 -"),
        ];
        if cfg!(unix) {
            kept.push(format!("PYTHONPATH={ws}/link python3 -"));
        }
        for command in kept {
            assert_eq!(
                without_local_pythonpath(&command, Some(&workspace)),
                command
            );
        }
    }

    #[test]
    fn python_timeouts_are_peeled_for_the_scan() {
        for (command, peeled) in [
            ("timeout 5 python - <<'PY'", "python - <<'PY'"),
            (
                "git diff && timeout 30s python3 -u -",
                "git diff && python3 -u -",
            ),
            ("(timeout 2m python3 <<PY", "(python3 <<PY"),
            ("timeout 5 python3>out.txt <<'PY'", "python3>out.txt <<'PY'"),
            (
                "timeout 5 python3&>out.txt <<'PY'",
                "python3&>out.txt <<'PY'",
            ),
            ("timeout 5 python3", "python3"),
            ("timeout 5 python3\t-", "python3\t-"),
            ("timeout 5 python3.12 -", "timeout 5 python3.12 -"),
            ("timeout 5 python3_helper -", "timeout 5 python3_helper -"),
            ("timeout 5 sh -c x", "timeout 5 sh -c x"),
            ("timeout -s KILL 5 python3 -", "timeout -s KILL 5 python3 -"),
        ] {
            assert_eq!(without_python_timeouts(command), peeled, "{command}");
        }
    }

    #[test]
    fn plain_wrappers_keep_python_reading_stdin() {
        for command in [
            "python",
            "python3 -",
            "python3 -I -",
            "python -u -",
            "python3 -I -u",
            "python -O",
            "python3 -OO -B -",
            "python3 -W error::DeprecationWarning",
            "python3 -W ignore -q -",
            "timeout 5 python3 -",
            "timeout 30s python -u -",
            "timeout 2m python3 -I -u -",
        ] {
            assert!(python_stdin(command), "{command}");
        }
    }

    #[test]
    fn other_words_are_not_python_reading_stdin() {
        for command in [
            "python3 script.py",
            "python3 -c pass",
            "python3 - -u",
            "python3 -u -u -",
            "python3 -m http.server",
            "python3  -",
            "timeout python3 -",
            "timeout -s KILL 5 python3 -",
            "timeout 5 sh -",
            "timeout 1.5x python3 -",
            "timeout 5 timeout 5 python3 -",
            "nice python3 -",
            "python3 -X importtime -",
            "python3 -O -O -",
            "python3 -W",
            "python3 -W error::pkg.Warn -",
            "python3 -W error:boom:UserWarning -",
            "python3 -W error::UserWarning:mod -",
            "python3 -W run -",
            "python3 -W error -W ignore -",
            "python3 -W error::NotAWarning -",
            "python3 -m pkg -",
            "python3 -i -",
            "python3 -E -",
            "python3 -S -",
        ] {
            assert!(!python_stdin(command), "{command}");
        }
    }
}
