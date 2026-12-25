//! The settings a Python program typed on standard input may carry in front
//! of its interpreter (`PYTHONHASHSEED=0 python3 - <<'PY'`), and which the
//! sandbox runner then sets for that one run.
//!
//! The hook clears a harmless setting before it judges a command, so a
//! setting it clears and this list does not would be allowed and then refused
//! by the runner. The runner asks this same question again for each setting
//! it is handed, so the two cannot drift apart.

use crate::command_compatibility::environment::ordinary_setting_name;
use crate::pretool::generic::inert_tool_settings::inert_tool_setting;

/// The presentation and locale names of the sink's closed list, taken with
/// any value.
const PYTHON_SETTINGS: [&str; 13] = [
    "LANG",
    "LANGUAGE",
    "LC_ALL",
    "TZ",
    "CI",
    "NO_COLOR",
    "FORCE_COLOR",
    "TERM",
    "COLUMNS",
    "LINES",
    "PYTHONUTF8",
    "PYTHONIOENCODING",
    "PYTHONUNBUFFERED",
];

/// Names Windows itself reads to find programs, libraries and folders. The
/// runner writes its own, so none is taken from a command.
const WINDOWS_NAMES: [&str; 25] = [
    "ALLUSERSPROFILE",
    "APPDATA",
    "COMPUTERNAME",
    "COMSPEC",
    "DRIVERDATA",
    "HOMEDRIVE",
    "HOMEPATH",
    "LOCALAPPDATA",
    "LOGONSERVER",
    "NUMBER_OF_PROCESSORS",
    "OS",
    "PATH",
    "PATHEXT",
    "PROGRAMDATA",
    "PSMODULEPATH",
    "PUBLIC",
    "SESSIONNAME",
    "SYSTEMDRIVE",
    "SYSTEMROOT",
    "TEMP",
    "TMP",
    "USERDOMAIN",
    "USERNAME",
    "USERPROFILE",
    "WINDIR",
];

/// The same, for the families Windows and .NET spell with a common start, and
/// for Python's own settings: those are taken only by name and value above.
const WINDOWS_PREFIXES: [&str; 11] = [
    "__",
    "COMMONPROGRAM",
    "COMPLUS_",
    "COR_",
    "CORECLR_",
    "DOTNET_",
    "PROCESSOR_",
    "PROGRAMFILES",
    "PROGRAMW6432",
    "PYTHON",
    "USERDOMAIN_",
];

/// The longest value an ordinary project setting may have.
const MAX_VALUE_CHARS: usize = 128;

/// Whether a contained Python run may be given `name` with this value.
///
/// Three kinds are: a locale or presentation name; a setting whose value is
/// read against a closed list (a hash seed, a port number); and a project's
/// own setting under an ordinary name, with a value that is one plain word or
/// a path below the run's folder. The run only ever sees the private copy, so
/// such a path names a file of that copy.
///
/// No value may hold a brace: the box puts its own folders in the place of
/// markers such as `{hol-guard-temp}`.
pub fn carried_python_setting(name: &str, value: &str) -> bool {
    if value.contains(['{', '}']) {
        return false;
    }
    PYTHON_SETTINGS.contains(&name)
        // Every contained run has this one on; Python reads an empty value
        // as off.
        || (name == "PYTHONDONTWRITEBYTECODE" && !value.is_empty())
        || (spelled_plainly(name) && inert_tool_setting(name, value))
        || (project_name(name) && plain_value(value))
}

fn spelled_plainly(name: &str) -> bool {
    name.bytes()
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn project_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    spelled_plainly(name)
        && !WINDOWS_NAMES.contains(&upper.as_str())
        && !WINDOWS_PREFIXES
            .iter()
            .any(|prefix| upper.starts_with(prefix))
        && ordinary_setting_name(name)
}

fn plain_value(value: &str) -> bool {
    value.len() <= MAX_VALUE_CHARS
        && !value.starts_with(['-', '/'])
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || b"._:+,-*?[]/".contains(&byte)
        })
        // `C:x` and `C:/x` name a drive, `https://x` an address, and `a:/x`
        // could be either.
        && value.as_bytes().get(1) != Some(&b':')
        && !value.contains(":/")
        && !value.contains("//")
        && value.split('/').all(|part| part != "..")
}

/// The settings with the last value of each name, which is the one a shell
/// hands on. Windows reads names without regard to case, so a command that
/// gives one name in two spellings does not say which value the run gets.
pub(super) fn last_of_each(settings: Vec<(String, String)>) -> Option<Vec<(String, String)>> {
    let mut kept: Vec<(String, String)> = Vec::new();
    for (name, value) in settings {
        match kept
            .iter_mut()
            .find(|(earlier, _)| earlier.eq_ignore_ascii_case(&name))
        {
            Some((earlier, _)) if *earlier != name => return None,
            Some((_, last)) => *last = value,
            None => kept.push((name, value)),
        }
    }
    Some(kept)
}

/// The words of a Python heredoc, also when a setting in front of it puts
/// quotes around a plain value (`SAMPLE_MODE="quick" python3 - <<'PY'`).
pub(super) fn heredoc_argv(command: &str) -> Option<Vec<String>> {
    use crate::python_heredoc_eval::python_heredoc_argv;
    python_heredoc_argv(command).or_else(|| python_heredoc_argv(&with_bare_values(command)?))
}

/// `command` with the quotes taken off each leading setting's value. Only a
/// value that reads the same without them is taken.
fn with_bare_values(command: &str) -> Option<String> {
    let mut bare = String::with_capacity(command.len());
    let mut rest = command.trim_start();
    while let Some((name, value)) = rest.split_once('=') {
        if !spelled_plainly(name) {
            break;
        }
        let quote = value.chars().next().filter(|first| "\"'".contains(*first));
        let (inner, after) = match quote {
            Some(quote) => value[1..].split_once(quote)?,
            None => value.split_at(value.find([' ', '\t'])?),
        };
        let same_without_quotes = inner
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-./:".contains(&byte));
        if quote.is_some() && !same_without_quotes {
            return None;
        }
        rest = after.trim_start_matches([' ', '\t']);
        if rest.len() == after.len() {
            return None;
        }
        bare.push_str(&format!("{name}={inner} "));
    }
    bare.push_str(rest);
    Some(bare)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_harmless_setting_is_carried() {
        for (name, value) in [
            ("PYTHONHASHSEED", "0"),
            ("PYTHONHASHSEED", "random"),
            ("PYTHONHASHSEED", "4294967295"),
            ("PORT", "3000"),
            ("SAMPLE_PORT", "55477"),
            ("TZ", "Europe/Paris"),
            ("LC_ALL", "C.UTF-8"),
            ("PYTHONUTF8", "1"),
            ("SAMPLE_MODE", "quick"),
            ("ROUNDS", "12"),
            ("SAMPLE_MODE", ""),
            ("SAMPLE_MODE", "app:b"),
            ("SAMPLE_OUT", "build/out.json"),
            ("PYTHONDONTWRITEBYTECODE", "1"),
            ("DEBUG", "app:*"),
        ] {
            assert!(carried_python_setting(name, value), "{name}={value}");
        }
    }

    #[test]
    fn a_setting_that_can_change_what_runs_is_not() {
        for (name, value) in [
            ("PYTHONHASHSEED", "x"),
            ("PYTHONHASHSEED", "4294967296"),
            ("PYTHONHASHSEED", ""),
            ("PYTHONDONTWRITEBYTECODE", ""),
            ("PYTHONPATH", "src"),
            ("PYTHONHOME", "src"),
            ("PYTHONSTARTUP", "a.py"),
            ("PYTHONINSPECT", "1"),
            ("PYTHONBREAKPOINT", "a.b"),
            ("PYTHONPLATLIBDIR", "lib"),
            ("PYTHONEXECUTABLE", "a"),
            ("__PYVENV_LAUNCHER__", "a"),
            ("PATH", "x"),
            ("Path", "x"),
            ("SystemRoot", "x"),
            ("OS", "x"),
            ("TEMP", "x"),
            ("tmp", "x"),
            ("COMSPEC", "x"),
            ("USERPROFILE", "x"),
            ("ProgramFiles", "x"),
            ("PROCESSOR_ARCHITECTURE", "x"),
            ("COR_PROFILER", "x"),
            ("HTTPS_PROXY", "x"),
            ("SSL_CERT_FILE", "x"),
            ("OPENSSL_CONF", "x"),
            ("LD_PRELOAD", "x"),
            ("NODE_OPTIONS", "x"),
            ("GIT_DIR", "x"),
            ("SAMPLE_TOKEN", "x"),
            ("PORT", "db.example.test:5432"),
            ("LANG", "{hol-guard-temp}"),
            ("SAMPLE_OUT", "{hol-guard-environment}"),
            ("", "x"),
            ("SAMPLE MODE", "x"),
        ] {
            assert!(!carried_python_setting(name, value), "{name}={value}");
        }
    }

    #[test]
    fn a_project_setting_names_nothing_outside_the_copy() {
        for value in [
            "/etc/hosts",
            "C:x",
            "C:/x",
            "//host/share",
            "https://example.test/x",
            "..",
            "../up",
            "a/../../up",
            "..\\up",
            "-x",
            "$HOME",
            "a b",
            "a=b",
            "%TEMP%",
            "a\nb",
            "é",
        ] {
            assert!(!carried_python_setting("SAMPLE_MODE", value), "{value}");
        }
        assert!(!carried_python_setting("SAMPLE_MODE", &"a".repeat(129)));
    }

    #[test]
    fn the_last_value_of_a_repeated_name_counts() {
        let pairs = |given: &[(&str, &str)]| {
            given
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect::<Vec<_>>()
        };
        assert_eq!(last_of_each(pairs(&[])), Some(pairs(&[])));
        assert_eq!(
            last_of_each(pairs(&[("A", "1"), ("B", "2"), ("A", "3")])),
            Some(pairs(&[("A", "3"), ("B", "2")]))
        );
        assert_eq!(last_of_each(pairs(&[("A", "1"), ("a", "1")])), None);
    }

    #[test]
    fn quotes_come_off_a_plain_value_only() {
        for (given, bare) in [
            ("A=\"x\" python3 -", "A=x python3 -"),
            ("A='x/y' B=2 python3 -", "A=x/y B=2 python3 -"),
            ("A=\"\" python3 -", "A= python3 -"),
            ("python3 - x=\"1\"", "python3 - x=\"1\""),
        ] {
            assert_eq!(with_bare_values(given).as_deref(), Some(bare), "{given}");
        }
        for given in [
            "A=\"$HOME\" python3 -",
            "A=\"a b\" python3 -",
            "A=\"~\" python3 -",
            "A=\"x\"y python3 -",
            "A=\"x python3 -",
            "A=\"x\"; python3 -",
        ] {
            assert_eq!(with_bare_values(given), None, "{given}");
        }
    }
}
