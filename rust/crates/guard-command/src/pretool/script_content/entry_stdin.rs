//! Whether an interpreter call takes its program from standard input.
//!
//! Such a program is not in the command, so nothing has read it. An option
//! this does not know is taken to stand alone: the call then names no script
//! and counts as one that reads its program.

use super::runs_text;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    Shell,
    Python,
    Node,
    /// `bun` and `deno`, which take a verb first.
    Runtime,
    Other,
}

/// What one option means for where the program comes from.
enum Meaning {
    /// The program is in the command, or in a module it names.
    Inline,
    /// The program is read from standard input.
    Reads,
    /// The next word is the option's value.
    Value,
    Alone,
}

const SHELLS: [&str; 10] = [
    "ash", "bash", "csh", "dash", "fish", "ksh", "mksh", "sh", "tcsh", "zsh",
];
const VERSIONED: [(&str, Family); 10] = [
    ("python", Family::Python),
    ("pypy", Family::Python),
    ("node", Family::Node),
    ("nodejs", Family::Node),
    ("ruby", Family::Other),
    ("perl", Family::Other),
    ("php", Family::Other),
    ("lua", Family::Other),
    ("luajit", Family::Other),
    ("tclsh", Family::Other),
];
/// Interpreters and prompts that have no version in their name.
const OTHERS: [&str; 10] = [
    "bpython",
    "ghci",
    "ipython",
    "irb",
    "jshell",
    "julia",
    "osascript",
    "r",
    "rscript",
    "wish",
];
/// Python modules that run what they read.
const PROMPTS: [&str; 4] = ["IPython", "asyncio", "code", "pdb"];

fn family(name: &str) -> Option<Family> {
    if SHELLS.contains(&name) {
        return Some(Family::Shell);
    }
    if matches!(name, "bun" | "deno") {
        return Some(Family::Runtime);
    }
    if matches!(name, "tsx" | "ts-node") {
        return Some(Family::Node);
    }
    if OTHERS.contains(&name) {
        return Some(Family::Other);
    }
    VERSIONED.iter().find_map(|(base, family)| {
        let version = name.strip_prefix(base)?;
        version
            .chars()
            .all(|c| c.is_ascii_digit() || ".-".contains(c))
            .then_some(*family)
    })
}

/// Whether `name`, a base name, is an interpreter or a shell.
pub(in crate::pretool) fn is_interpreter(name: &str) -> bool {
    family(&name.to_ascii_lowercase()).is_some()
}

/// Whether `name`, started with `arguments`, runs what its standard input
/// carries.
pub(in crate::pretool) fn runs_standard_input(name: &str, arguments: &[&str]) -> bool {
    let name = name.to_ascii_lowercase();
    let Some(family) = family(&name) else {
        return false;
    };
    if arguments
        .first()
        .is_some_and(|word| only_prints(family, &name, word))
    {
        return false;
    }
    let mut words = arguments.iter().copied();
    while let Some(word) = words.next() {
        if standard_input(word) {
            return true;
        }
        if word == "--" {
            return words.next().is_none_or(standard_input);
        }
        if word.starts_with('-') || (family == Family::Shell && word.starts_with('+')) {
            match option(family, &name, word, words.clone().next()) {
                Meaning::Inline => return false,
                Meaning::Reads => return true,
                Meaning::Value => {
                    words.next();
                }
                Meaning::Alone => {}
            }
        } else if family == Family::Runtime && word == "run" {
            continue;
        } else {
            return family == Family::Runtime && word == "repl";
        }
    }
    true
}

/// Whether the call only prints its version or help, and reads no program.
pub(super) fn prints_and_ends(name: &str, arguments: &[&str]) -> bool {
    let name = name.to_ascii_lowercase();
    family(&name).is_some_and(|family| {
        arguments
            .first()
            .is_some_and(|word| only_prints(family, &name, word))
    })
}

fn standard_input(word: &str) -> bool {
    matches!(
        word,
        "-" | "/dev/stdin" | "/dev/fd/0" | "/proc/self/fd/0" | "/proc/thread-self/fd/0"
    )
}

/// Whether a first option prints the version or the help and ends the call.
fn only_prints(family: Family, name: &str, word: &str) -> bool {
    match word {
        "--version" | "--help" => true,
        "-V" | "-VV" => family == Family::Python,
        "-v" => {
            matches!(family, Family::Node | Family::Runtime)
                || ["perl", "php", "lua"]
                    .iter()
                    .any(|base| name.starts_with(base))
        }
        _ => false,
    }
}

fn option(family: Family, name: &str, word: &str, next: Option<&str>) -> Meaning {
    match family {
        Family::Shell => shell_option(name, word),
        Family::Python => python_option(word, next),
        Family::Node | Family::Runtime => {
            let key = word.split_once('=').map_or(word, |(key, _)| key);
            match key {
                "-e" | "--eval" | "-p" | "--print" | "-pe" => Meaning::Inline,
                "-i" | "--interactive" => Meaning::Reads,
                "-r"
                | "--require"
                | "--import"
                | "--loader"
                | "--experimental-loader"
                | "-C"
                | "--conditions"
                | "--input-type"
                | "--preload"
                    if key == word =>
                {
                    Meaning::Value
                }
                _ => Meaning::Alone,
            }
        }
        Family::Other => match word {
            "-I" => Meaning::Value,
            "-l" if name.starts_with("lua") => Meaning::Value,
            "-d" | "-z" if name.starts_with("php") => Meaning::Value,
            "-C" if name.starts_with("ruby") => Meaning::Value,
            _ if runs_text(name, word) => Meaning::Inline,
            _ => Meaning::Alone,
        },
    }
}

fn shell_option(name: &str, word: &str) -> Meaning {
    if let Some(long) = word.strip_prefix("--") {
        return match long {
            "rcfile" | "init-file" | "init-command" => Meaning::Value,
            _ if long.starts_with("command") => Meaning::Inline,
            _ => Meaning::Alone,
        };
    }
    let letters = &word[1..];
    if letters.contains('c') {
        Meaning::Inline
    } else if letters.contains('s') {
        Meaning::Reads
    } else if letters.ends_with(['o', 'O']) || (name == "fish" && letters.ends_with('C')) {
        Meaning::Value
    } else {
        Meaning::Alone
    }
}

fn python_option(word: &str, next: Option<&str>) -> Meaning {
    if word.starts_with("--") {
        return if word == "--check-hash-based-pycs" {
            Meaning::Value
        } else {
            Meaning::Alone
        };
    }
    for (at, letter) in word.char_indices().skip(1) {
        let rest = &word[at + 1..];
        match letter {
            'c' => return Meaning::Inline,
            'm' => {
                let module = if rest.is_empty() {
                    next.unwrap_or_default()
                } else {
                    rest
                };
                return if PROMPTS.contains(&module) {
                    Meaning::Reads
                } else {
                    Meaning::Inline
                };
            }
            'W' | 'X' if rest.is_empty() => return Meaning::Value,
            'W' | 'X' => return Meaning::Alone,
            _ => {}
        }
    }
    Meaning::Alone
}

#[cfg(test)]
mod tests {
    use super::runs_standard_input;

    fn reads(command: &str) -> bool {
        let words: Vec<&str> = command.split(' ').collect();
        runs_standard_input(words[0], &words[1..])
    }

    #[test]
    fn a_program_from_standard_input_is_told_from_a_named_one() {
        for command in [
            "sh",
            "sh -",
            "sh -s one two",
            "bash -eu",
            "bash -euo pipefail",
            "bash +x",
            "bash --rcfile notes.txt",
            "bash /dev/stdin",
            "zsh -s",
            "fish",
            "tcsh",
            "sh -s --version",
            "python3",
            "python3 -",
            "python3 - one",
            "python3 -I",
            "python3 -W ignore",
            "python3 -Wdefault::ImportWarning",
            "python3.12 -u",
            "python3 -m code",
            "node -",
            "node -r ./setup.js",
            "nodejs",
            "bun run -",
            "deno run -",
            "deno repl",
            "ruby",
            "ruby -I lib",
            "perl5.36 -w",
            "php",
            "lua -",
            "osascript",
            "Rscript -",
        ] {
            assert!(reads(command), "{command}");
        }
        for command in [
            "sh run.sh",
            "sh --version",
            "bash -euo pipefail run.sh",
            "bash -lc ls",
            "bash -- run.sh",
            "python3 -V",
            "python3 run.py -",
            "python3 -m json.tool",
            "python3 -Im json.tool",
            "python3 -W ignore run.py",
            "python3 -c pass",
            "node run.js",
            "node -v",
            "node -e 1",
            "node -r ./setup.js run.js",
            "bun run build.ts",
            "ruby run.rb",
            "perl -I lib run.pl",
            "phpunit",
            "luacheck",
            "wc -",
        ] {
            assert!(!reads(command), "{command}");
        }
    }
}
