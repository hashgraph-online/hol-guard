//! BPN-T063: the files a browser Guard started downloaded, so a later shell card says where one
//! came from.
//!
//! The browser relay records each download it hands to the driver in a small ledger in the Guard
//! home. A shell command that runs or opens one of those files is a review whose reason names
//! the file and its source site. The ledger only adds that line and that review: it never allows
//! anything.

use std::borrow::Cow;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{json, Value};

use crate::command_model::CommandSegment;
use crate::is_plain_cd_target;

/// The ledger file in the Guard home, one JSON object per line.
pub const LEDGER_FILE: &str = "browser-downloads.v1.jsonl";
/// The most downloads the ledger remembers. Records whose file is gone go first, then the
/// oldest record of the site with the most records, so one site cannot push out another's.
const MAX_ENTRIES: usize = 256;
/// A ledger larger than this is not read.
const MAX_LEDGER_BYTES: u64 = 512 * 1024;
/// Programs that open or install every file they are given.
const OPENERS: &[&str] = &[
    "dpkg",
    "hdiutil",
    "installer",
    "msiexec",
    "open",
    "rpm",
    "xdg-open",
];
/// How an interpreter reads its command line: it runs only its first operand, and the rest
/// are that script's arguments.
struct Interpreter {
    names: &'static [&'static str],
    /// Options after which the first operand is not a file it runs: code given inline, a
    /// module, standard input, or a syntax check that runs nothing.
    no_script: &'static [&'static str],
    /// Options whose value is the next word, not the script.
    takes_value: &'static [&'static str],
    /// Options whose value is a file the interpreter also runs, before the script.
    preloads: &'static [&'static str],
    /// Whether `+` starts an option, as it does for a shell.
    plus_options: bool,
    /// Options that only check the script, so preloads do not run either.
    checks_only: &'static [&'static str],
    /// The option that moves the interpreter to another folder before it reads its files.
    changes_folder: Option<&'static str>,
    /// The option whose value names a module the interpreter finds from its folder and runs.
    module: Option<&'static str>,
}

const INTERPRETERS: &[Interpreter] = &[
    Interpreter {
        names: &["bash", "dash", "ksh", "sh", "zsh"],
        no_script: &["-c", "-n", "-s", "--noexec"],
        takes_value: &["-o", "+o", "-O", "+O", "--rcfile", "--init-file"],
        preloads: &[],
        plus_options: true,
        checks_only: &[],
        changes_folder: None,
        module: None,
    },
    Interpreter {
        names: &["python", "python3"],
        no_script: &["-c", "-m", "-"],
        takes_value: &["-W", "-X", "--check-hash-based-pycs"],
        preloads: &[],
        plus_options: false,
        checks_only: &[],
        changes_folder: None,
        module: Some("-m"),
    },
    Interpreter {
        names: &["node"],
        no_script: &["-e", "--eval", "-p", "--print", "-c", "--check", "-"],
        takes_value: &["--input-type", "-C", "--conditions"],
        preloads: &["-r", "--require", "--import", "--loader"],
        plus_options: false,
        checks_only: &[],
        changes_folder: None,
        module: None,
    },
    // `-n` and `-p` run the script in a loop over its input, so they are not listed here.
    Interpreter {
        names: &["perl"],
        no_script: &["-e", "-E", "-c", "-"],
        takes_value: &["-I", "-M", "-m"],
        preloads: &[],
        plus_options: false,
        checks_only: &[],
        changes_folder: None,
        module: None,
    },
    Interpreter {
        names: &["ruby"],
        no_script: &["-e", "-c", "-"],
        takes_value: &["-I", "-C", "-E", "-F"],
        preloads: &["-r"],
        plus_options: false,
        checks_only: &["-c"],
        changes_folder: Some("-C"),
        module: None,
    },
];

/// One download the relay handed to the driver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DownloadRecord {
    /// Where the driver found the file.
    pub path: PathBuf,
    /// The name the site suggested.
    pub name: String,
    /// The site it came from, when it had one.
    pub site: Option<String>,
    /// Its kind, as a card names it.
    pub kind: String,
    pub size: u64,
    /// Set when a command was matched to this record by file name alone, because Guard could not
    /// tell which folder the command read it from. Not stored.
    pub by_name: bool,
}

impl DownloadRecord {
    fn to_line(&self) -> String {
        json!({
            "path": self.path.to_string_lossy(),
            "name": self.name,
            "site": self.site,
            "kind": self.kind,
            "size": self.size,
        })
        .to_string()
    }

    fn from_line(line: &str) -> Option<Self> {
        let value: Value = serde_json::from_str(line).ok()?;
        Some(Self {
            path: PathBuf::from(value.get("path")?.as_str()?),
            name: value.get("name")?.as_str()?.to_owned(),
            site: value.get("site").and_then(Value::as_str).map(str::to_owned),
            kind: value.get("kind")?.as_str()?.to_owned(),
            size: value.get("size")?.as_u64()?,
            by_name: false,
        })
    }

    /// The line a shell card adds for a command that runs this file.
    pub fn provenance(&self) -> String {
        let site = self.site.as_deref().map_or("an unknown site", |site| {
            site.split_once("://").map_or(site, |(_, host)| host)
        });
        if self.by_name {
            return format!(
                "The browser downloaded a {} named {} from {site}; Guard could not tell whether \
                 this command uses that file or another of the same name.",
                self.kind, self.name
            );
        }
        format!(
            "{} is a {} the browser downloaded from {site}.",
            self.name, self.kind
        )
    }
}

fn read(guard_home: &Path) -> Vec<DownloadRecord> {
    let path = guard_home.join(LEDGER_FILE);
    let too_large = fs::metadata(&path).map_or(true, |meta| meta.len() > MAX_LEDGER_BYTES);
    if too_large {
        return Vec::new();
    }
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(DownloadRecord::from_line)
        .collect()
}

/// Drops records until at most `MAX_ENTRIES` remain: first the oldest whose file is gone or has
/// changed size, since those match nothing, then the oldest of the site holding the most records.
fn trim(entries: &mut Vec<DownloadRecord>) {
    let excess = entries.len().saturating_sub(MAX_ENTRIES);
    if excess == 0 {
        return;
    }
    let mut stale = 0;
    entries.retain(|known| {
        let live = fs::metadata(&known.path).is_ok_and(|meta| meta.len() == known.size);
        if live || stale == excess {
            return true;
        }
        stale += 1;
        false
    });
    while entries.len() > MAX_ENTRIES {
        let mut counts: Vec<(Option<&str>, usize)> = Vec::new();
        for known in entries.iter() {
            let site = known.site.as_deref();
            match counts.iter_mut().find(|(seen, _)| *seen == site) {
                Some((_, count)) => *count += 1,
                None => counts.push((site, 1)),
            }
        }
        let mut busiest = counts[0];
        for candidate in &counts[1..] {
            if candidate.1 > busiest.1 {
                busiest = *candidate;
            }
        }
        let busiest = busiest.0.map(str::to_owned);
        let index = entries
            .iter()
            .position(|known| known.site == busiest)
            .unwrap_or(0);
        entries.remove(index);
    }
}

/// Adds `entry` to the ledger in `guard_home`, replacing an older record of the same path.
/// Writers take turns through a lock file, so two downloads finishing together both stay.
pub fn record(guard_home: &Path, entry: &DownloadRecord) -> io::Result<()> {
    let lock = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(guard_home.join(format!("{LEDGER_FILE}.lock")))?;
    lock.lock()?;
    let mut entries = read(guard_home);
    entries.retain(|known| known.path != entry.path);
    entries.push(entry.clone());
    trim(&mut entries);
    let mut text = String::new();
    for known in &entries {
        text.push_str(&known.to_line());
        text.push('\n');
    }
    let target = guard_home.join(LEDGER_FILE);
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let staged = guard_home.join(format!(
        "{LEDGER_FILE}.{}.{}.tmp",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ));
    let written = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staged)
        .and_then(|mut file| {
            file.write_all(text.as_bytes())?;
            file.sync_all()
        })
        .and_then(|()| fs::rename(&staged, &target));
    if written.is_err() {
        let _ = fs::remove_file(&staged);
    }
    written
}

/// The recorded download at `path`, when the file there still has the recorded size.
pub fn find(guard_home: &Path, path: &Path) -> Option<DownloadRecord> {
    let real = fs::canonicalize(path).ok()?;
    let size = fs::metadata(&real).ok()?.len();
    read(guard_home).into_iter().rev().find(|known| {
        fs::canonicalize(&known.path).ok().as_ref() == Some(&real) && known.size == size
    })
}

/// The recorded download named `word`. A relative name is read from `cwd`; where the folder is
/// not known, after a `cd` the command does not spell plainly, any recorded download of that name
/// still on disk counts.
fn named(guard_home: &Path, cwd: Option<&Path>, word: &str) -> Option<DownloadRecord> {
    let path = Path::new(word);
    if path.is_absolute() {
        return find(guard_home, path);
    }
    if let Some(cwd) = cwd {
        return find(guard_home, &cwd.join(path));
    }
    let name = path.file_name()?;
    read(guard_home)
        .into_iter()
        .rev()
        .filter(|known| known.path.file_name() == Some(name))
        .find_map(|known| find(guard_home, &known.path))
        .map(|record| DownloadRecord {
            by_name: true,
            ..record
        })
}

/// The files a segment runs or opens: its executable, every file an opener is given, and the
/// script an interpreter runs.
fn operands(segment: &CommandSegment) -> Vec<Cow<'_, str>> {
    let Some(executable) = segment.executable.as_deref() else {
        return Vec::new();
    };
    let mut words = Vec::new();
    if executable.contains('/') {
        words.push(Cow::Borrowed(executable));
    }
    let program = executable.rsplit('/').next().unwrap_or(executable);
    let arguments = segment.arguments.iter().map(String::as_str);
    if OPENERS.contains(&program) {
        words.extend(
            arguments
                .filter(|word| !word.starts_with('-'))
                .map(Cow::Borrowed),
        );
    } else if let Some(interpreter) = INTERPRETERS
        .iter()
        .find(|interpreter| interpreter.names.contains(&program))
    {
        words.extend(interpreted(interpreter, arguments));
    }
    words
}

/// The files `python -m dotted.name` may run from the folder it starts in: the module, a
/// package's `__main__.py`, and the `__init__.py` of every package on the way.
pub(crate) fn module_files(name: &str) -> Vec<Cow<'static, str>> {
    let parts: Vec<&str> = name.split('.').collect();
    if parts
        .iter()
        .any(|part| part.is_empty() || part.contains('/'))
    {
        return Vec::new();
    }
    let mut files = Vec::new();
    for depth in 1..=parts.len() {
        files.push(Cow::Owned(format!(
            "{}/__init__.py",
            parts[..depth].join("/")
        )));
    }
    let path = parts.join("/");
    files.push(Cow::Owned(format!("{path}.py")));
    files.push(Cow::Owned(format!("{path}/__main__.py")));
    files
}

/// The files an interpreter runs: its preloads and its script. After inline code only preloads
/// are read; a syntax check runs neither. Once the interpreter moves to another folder, a
/// relative name is not one the shell would find, so only absolute names are kept.
fn interpreted<'a>(
    interpreter: &Interpreter,
    mut arguments: impl Iterator<Item = &'a str>,
) -> Vec<Cow<'a, str>> {
    let mut found = Vec::new();
    let (mut inline, mut checking, mut moved) = (false, false, false);
    while let Some(word) = arguments.next() {
        let (flag, attached) = match word.split_once('=') {
            Some((flag, value)) if word.starts_with("--") => (flag, Some(value)),
            _ => (word, None),
        };
        if interpreter.preloads.contains(&flag) {
            found.extend(attached.or_else(|| arguments.next()).map(Cow::Borrowed));
            continue;
        }
        if let Some(option) = interpreter.module.filter(|_| !inline) {
            if let Some(attached) = word.strip_prefix(option) {
                let name = if attached.is_empty() {
                    arguments.next()
                } else {
                    Some(attached)
                };
                found.extend(name.map(module_files).unwrap_or_default());
                break;
            }
        }
        if let Some(option) = interpreter.changes_folder {
            if word.starts_with(option) {
                moved = true;
                if word == option {
                    arguments.next();
                }
                continue;
            }
        }
        if interpreter.checks_only.contains(&word) {
            checking = true;
        }
        if inline || interpreter.no_script.contains(&word) {
            inline = true;
            continue;
        }
        if interpreter.takes_value.contains(&word) {
            arguments.next();
            continue;
        }
        if word == "--" {
            found.extend(arguments.next().map(Cow::Borrowed));
            break;
        }
        let option = word.starts_with('-') || (interpreter.plus_options && word.starts_with('+'));
        if !option {
            found.push(Cow::Borrowed(word));
            break;
        }
    }
    if checking {
        return Vec::new();
    }
    if moved {
        found.retain(|word| Path::new(word.as_ref()).is_absolute());
    }
    found
}

/// The first recorded download a command runs or opens. The folder a relative name is read from
/// follows each `cd` in the command.
pub fn segment_download(
    guard_home: &Path,
    cwd: Option<&Path>,
    segments: &[CommandSegment],
) -> Option<DownloadRecord> {
    if !guard_home.join(LEDGER_FILE).is_file() {
        return None;
    }
    let mut folder = cwd.map(Path::to_path_buf);
    for segment in segments {
        if segment.executable.as_deref() == Some("cd") {
            // A `cd` inside a pipeline runs in its own process and leaves the shell where it was.
            // The last part may run in the shell itself (bash's `lastpipe`), so after it the
            // folder is unknown.
            let parts: Vec<usize> = segments
                .iter()
                .filter(|other| other.execution_context == segment.execution_context)
                .map(|other| other.pipeline_index)
                .collect();
            let last = parts.iter().copied().max().unwrap_or(0);
            if parts.len() > 1 && segment.pipeline_index == last {
                folder = None;
            } else if parts.len() == 1 {
                folder = match (segment.arguments.as_slice(), &folder) {
                    ([target], _) if !is_plain_cd_target(target) || target.starts_with('~') => None,
                    ([target], _) if Path::new(target).is_absolute() => Some(PathBuf::from(target)),
                    ([target], Some(now)) => Some(now.join(target)),
                    _ => None,
                };
            }
            continue;
        }
        let found = operands(segment)
            .into_iter()
            .find_map(|word| named(guard_home, folder.as_deref(), &word));
        if found.is_some() {
            return found;
        }
    }
    None
}

#[cfg(test)]
#[path = "browser_download_ledger_tests.rs"]
mod tests;
