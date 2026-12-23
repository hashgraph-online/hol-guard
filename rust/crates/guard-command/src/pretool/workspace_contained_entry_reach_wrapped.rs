//! Wrappers whose command does not simply follow their options: some take a
//! file or a machine name first, and some hand their words to a shell.

use super::options::{self, operands, Options};
use super::Walk;
use std::path::Path;

const FLOCK: Options = Options {
    flags: &[
        "-F",
        "-e",
        "-n",
        "-o",
        "-s",
        "-u",
        "-x",
        "--close",
        "--exclusive",
        "--nb",
        "--no-fork",
        "--nonblock",
        "--shared",
        "--unlock",
        "--verbose",
    ],
    values: &["-E", "-w", "--conflict-exit-code", "--timeout"],
    ..options::NONE
};
const WATCH: Options = Options {
    flags: &[
        "-b",
        "-c",
        "-C",
        "-d",
        "-e",
        "-f",
        "-g",
        "-p",
        "-r",
        "-t",
        "-w",
        "-x",
        "--beep",
        "--chgexit",
        "--color",
        "--differences",
        "--errexit",
        "--exec",
        "--follow",
        "--no-color",
        "--no-rerun",
        "--no-title",
        "--no-wrap",
        "--precise",
    ],
    values: &["-n", "-q", "-s", "--equexit", "--interval", "--shotsdir"],
    attached: &["--differences"],
    ..options::NONE
};
const MACHINES: Options = Options {
    flags: &[
        "-3",
        "-B",
        "-F",
        "-I",
        "-L",
        "-R",
        "-S",
        "-T",
        "-X",
        "-Z",
        "-c",
        "-v",
        "-32",
        "-64",
        "-arm64",
        "-arm64e",
        "-h",
        "-i386",
        "-x86_64",
        "-x86_64h",
        "--3gb",
        "--addr-no-randomize",
        "--uname-2.6",
        "--verbose",
    ],
    values: &["-arch", "-d", "-e"],
    ..options::NONE
};
const MACHINE_NAMES: &[&str] = &[
    "aarch64", "arm", "arm64", "armv7l", "i386", "i486", "i586", "i686", "linux32", "linux64",
    "ppc", "ppc64", "ppc64le", "riscv64", "s390x", "x86_64",
];
/// The options of `script` and `hyperfine` that take a value.
const SCRIPT_VALUES: &str = "BEIOTmo";
const TIMED_VALUES: &[&str] = &[
    "-M",
    "-S",
    "-m",
    "-n",
    "-r",
    "-u",
    "-w",
    "--command-name",
    "--export-asciidoc",
    "--export-csv",
    "--export-json",
    "--export-markdown",
    "--export-orgmode",
    "--input",
    "--max-runs",
    "--min-benchmarking-time",
    "--min-runs",
    "--output",
    "--runs",
    "--shell",
    "--sort",
    "--style",
    "--time-unit",
    "--warmup",
];
const TIMED_TEXTS: &[&str] = &[
    "-C",
    "-c",
    "-p",
    "-s",
    "--cleanup",
    "--conclude",
    "--prepare",
    "--reference",
    "--setup",
];

/// Whether `program` is one of the wrappers read here.
pub(super) fn reads(program: &str) -> bool {
    matches!(
        program,
        "arch" | "flock" | "hyperfine" | "linux32" | "linux64" | "script" | "setarch" | "watch"
    )
}

impl Walk<'_> {
    pub(super) fn shaped(
        &mut self,
        program: &str,
        rest: &[&str],
        folder: &Path,
        depth: usize,
    ) -> Option<()> {
        match program {
            "flock" => {
                let after = rest.get(operands(rest, &FLOCK)? + 1..).unwrap_or_default();
                match after {
                    ["-c" | "--command", text, ..] => self.script(text, folder, depth),
                    ["-c" | "--command"] => None,
                    _ => self.launch(after, folder, depth),
                }
            }
            "watch" => {
                let at = operands(rest, &WATCH)?;
                let direct = rest[..at]
                    .iter()
                    .any(|word| *word == "--exec" || !word.starts_with("--") && word.contains('x'));
                match &rest[at..] {
                    [] => Some(()),
                    words if direct => self.launch(words, folder, depth),
                    words => self.script(&words.join(" "), folder, depth),
                }
            }
            "script" => self.recorded(rest, folder, depth),
            "hyperfine" => self.timed(rest, folder, depth),
            _ => {
                let named = rest
                    .first()
                    .is_some_and(|word| MACHINE_NAMES.contains(word));
                let rest = &rest[usize::from(named)..];
                self.launch(&rest[operands(rest, &MACHINES)?..], folder, depth)
            }
        }
    }

    /// `script [-c text] [file]`, or `script [file [command]]` on a Mac.
    fn recorded(&mut self, rest: &[&str], folder: &Path, depth: usize) -> Option<()> {
        let (mut at, mut file) = (0, false);
        while let Some(word) = rest.get(at) {
            at += 1;
            if let Some(long) = word.strip_prefix("--") {
                let (name, value) = match long.split_once('=') {
                    Some((name, value)) => (name, Some(value)),
                    None => (long, None),
                };
                if name.len() > 2 && "command".starts_with(name) {
                    let text = value.or_else(|| rest.get(at).copied())?;
                    return self.script(text, folder, depth);
                }
                let takes = ["echo", "log-", "output-limit"];
                if value.is_none() && takes.iter().any(|option| name.starts_with(option)) {
                    at += 1;
                }
            } else if let Some(cluster) = word.strip_prefix('-').filter(|rest| !rest.is_empty()) {
                let found = cluster.find(|letter: char| {
                    letter == 'c' || letter == 't' || SCRIPT_VALUES.contains(letter)
                });
                let Some(found) = found else { continue };
                let attached = &cluster[found + 1..];
                let next = rest.get(at).copied();
                if cluster[found..].starts_with('c') {
                    let text = Some(attached).filter(|text| !text.is_empty()).or(next)?;
                    return self.script(text, folder, depth);
                }
                // `-t` takes a number on a Mac, and only an attached file elsewhere.
                let number = next.is_some_and(|next| next.bytes().all(|c| c.is_ascii_digit()));
                let takes = !cluster[found..].starts_with('t') || number;
                at += usize::from(attached.is_empty() && takes);
            } else if file {
                return self.launch(&rest[at - 1..], folder, depth);
            } else {
                file = true;
            }
        }
        Some(())
    }

    /// `hyperfine` hands each operand, and the text of some options, to a shell.
    fn timed(&mut self, rest: &[&str], folder: &Path, depth: usize) -> Option<()> {
        let mut words = rest.iter().copied();
        while let Some(word) = words.next() {
            let (name, value) = match word.split_once('=') {
                Some((name, value)) if name.starts_with("--") => (name, Some(value)),
                _ => (word, None),
            };
            if TIMED_TEXTS.contains(&name) {
                self.script(value.or_else(|| words.next())?, folder, depth)?;
            } else if TIMED_VALUES.contains(&name) {
                value.or_else(|| words.next())?;
            } else if matches!(name, "-L" | "--parameter-list") {
                words.nth(1)?;
            } else if matches!(name, "-P" | "--parameter-scan") {
                words.nth(2)?;
            } else if !word.starts_with('-') {
                self.script(word, folder, depth)?;
            } else if matches!(name, "-N" | "-i" | "--ignore-failure" | "--show-output") {
                // Stands alone, or carries its value in the same word.
            } else {
                return None;
            }
        }
        Some(())
    }
}
