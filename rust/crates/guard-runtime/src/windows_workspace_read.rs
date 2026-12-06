//! Guard's own reader for the read-only search and listing steps of a Windows
//! workspace chain.
//!
//! macOS and Linux run `grep -r`, `find`, `rg` and the like inside the shell
//! sandbox. On Windows the GNU builds Git installs are x64 programs that cannot
//! start in an AppContainer on every machine, and starting them outside one
//! would hand them the user's files. So the sink starts no program for these
//! steps: the runtime reads the workspace itself, here, and prints what the
//! tool would have printed.
//!
//! The reader only reads. It stays inside the workspace root, never follows a
//! symlink, junction or mount point, never opens a file with a second hard
//! link, and treats `.git` and every file the credential patterns name as
//! absent, the way the sandbox's private copy leaves them out. Each plan is
//! held to [`reader_step::admits`] again before anything is read.
use guard_command::pretool::windows_workspace::reader_step;
use regex::Regex;
use serde_json::{json, Value};
use std::cell::Cell;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

#[path = "windows_workspace_read_search.rs"]
mod search;
#[path = "windows_workspace_read_text.rs"]
mod text;

/// Entries one plan may visit before the reader stops with an error.
const MAX_ENTRIES: usize = 200_000;
/// The largest file the reader opens; a bigger one reads as unreadable.
const MAX_FILE_BYTES: u64 = 32 * 1024 * 1024;
/// Output one stage may print before the rest is cut off.
const MAX_OUTPUT: usize = 8 * 1024 * 1024;
/// File bytes one stage may hold at once across all the files it names.
const MAX_INPUT_TOTAL: usize = 64 * 1024 * 1024;
const TOO_LARGE: &str = "the output is larger than Guard reads in one step";
const INPUT_TOO_LARGE: &str = "the input is larger than Guard reads in one step";
/// Time one plan may take; below the 30 seconds the sink gives a step.
const DEADLINE: Duration = Duration::from_secs(20);
/// The largest answer the resident sends back, with room for its envelope.
const MAX_REPLY: usize = crate::MAX_NATIVE_RESPONSE_BYTES - 128 * 1024;

/// What one stage printed and how it ended.
#[derive(Default, Debug)]
pub(crate) struct Output {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub status: i32,
    /// Set when more was printed than [`MAX_OUTPUT`] keeps; the plan then
    /// fails rather than hand a cut-off answer to the next stage.
    pub overflow: bool,
}

impl Output {
    fn out(&mut self, bytes: &[u8]) {
        let room = MAX_OUTPUT.saturating_sub(self.stdout.len());
        self.overflow |= bytes.len() > room;
        self.stdout
            .extend_from_slice(&bytes[..bytes.len().min(room)]);
    }
    fn line(&mut self, text: &str) {
        self.out(text.as_bytes());
        self.out(b"\n");
    }
    fn error(&mut self, text: &str) {
        self.stderr.extend_from_slice(text.as_bytes());
        self.stderr.push(b'\n');
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Kind {
    File,
    Dir,
}

/// The workspace as the reader sees it.
pub(crate) struct Fs {
    root: PathBuf,
    /// The root as the file system names it: long names, no links. A path
    /// Windows resolved (an 8.3 short name, or a file swapped for a link after
    /// the check) is judged against this one.
    canonical_root: PathBuf,
    patterns: Vec<Regex>,
    visited: Cell<usize>,
    deadline: Instant,
}

impl Fs {
    pub(crate) fn new(root: &Path) -> Result<Self, String> {
        let patterns = guard_command::credential_patterns::patterns()
            .iter()
            .map(|pattern| Regex::new(pattern))
            .collect::<Result<_, _>>()
            .map_err(|_| "Credential patterns are unavailable.".to_owned())?;
        let canonical_root = std::fs::canonicalize(root)
            .map_err(|_| "The workspace is not a directory.".to_owned())?;
        Ok(Self {
            root: root.to_path_buf(),
            canonical_root,
            patterns,
            visited: Cell::new(0),
            deadline: Instant::now() + DEADLINE,
        })
    }

    /// `word` read from `cwd`, without touching the disk; `None` when it
    /// climbs out of the root.
    pub(crate) fn resolve(&self, cwd: &Path, word: &str) -> Option<PathBuf> {
        let mut path = cwd.to_path_buf();
        for part in word.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    if path == self.root || !path.pop() {
                        return None;
                    }
                }
                name => path.push(name),
            }
        }
        path.starts_with(&self.root).then_some(path)
    }

    /// Whether the sandbox copy would leave `path` out.
    fn withheld(&self, path: &Path) -> bool {
        withheld_under(path, &self.root, &self.patterns)
    }

    /// Whether a path the file system resolved (long names, links followed)
    /// is one the sandbox copy would leave out, or lies outside the root.
    pub(crate) fn withheld_resolved(&self, path: &Path) -> bool {
        withheld_under(path, &self.canonical_root, &self.patterns)
    }

    /// Stop a walk that ran past its budget.
    pub(crate) fn tick(&self) -> Result<(), String> {
        self.visited.set(self.visited.get() + 1);
        if self.visited.get() > MAX_ENTRIES || Instant::now() > self.deadline {
            return Err("the search is larger than Guard reads in one step".to_owned());
        }
        Ok(())
    }

    /// What `path` is, or `None` when it is missing, withheld or a link, or
    /// any folder above it inside the root is a link.
    pub(crate) fn kind(&self, path: &Path) -> Option<Kind> {
        if self.withheld(path) {
            return None;
        }
        let relative = path.strip_prefix(&self.root).ok()?;
        let mut current = self.root.clone();
        for part in relative.components() {
            let Component::Normal(name) = part else {
                return None;
            };
            current.push(name);
            if std::fs::symlink_metadata(&current)
                .ok()?
                .file_type()
                .is_symlink()
            {
                return None;
            }
        }
        // The spelling can name a withheld entry by another name (an 8.3 short
        // name such as `GIT~1`, or a stream such as `.env::$DATA`), so the
        // name the file system resolves is checked too. Names a walk lists are
        // already long names, so only a spelling that could be an alias pays
        // for the lookup.
        if may_be_alias(path.strip_prefix(&self.root).unwrap_or(path))
            && self.withheld_resolved(&std::fs::canonicalize(path).ok()?)
        {
            return None;
        }
        let metadata = std::fs::symlink_metadata(path).ok()?;
        if metadata.is_dir() {
            Some(Kind::Dir)
        } else if metadata.is_file() {
            Some(Kind::File)
        } else {
            None
        }
    }

    /// The entries of `dir` the reader may see, sorted the way NTFS lists
    /// them. Links and withheld entries are left out.
    pub(crate) fn list(&self, dir: &Path) -> Result<Vec<(String, Kind)>, String> {
        let entries = std::fs::read_dir(dir).map_err(|error| error.to_string())?;
        let mut names = Vec::new();
        // An entry that cannot be read fails the walk rather than vanish from
        // it, so a search never reports "no match" for a file it skipped.
        for entry in entries {
            self.tick()?;
            let entry = entry.map_err(|error| error.to_string())?;
            let kind = entry.file_type().map_err(|error| error.to_string())?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = dir.join(&name);
            if kind.is_symlink() || self.withheld(&path) {
                continue;
            }
            if kind.is_dir() {
                names.push((name, Kind::Dir));
            } else if kind.is_file() {
                names.push((name, Kind::File));
            }
        }
        names.sort_by(|a, b| {
            a.0.to_lowercase()
                .cmp(&b.0.to_lowercase())
                .then(a.0.cmp(&b.0))
        });
        Ok(names)
    }

    /// The bytes of one file inside the root.
    pub(crate) fn read(&self, path: &Path) -> Result<Vec<u8>, String> {
        self.read_with_limit(path, MAX_FILE_BYTES as usize)
    }

    fn read_with_limit(&self, path: &Path, remaining: usize) -> Result<Vec<u8>, String> {
        if Instant::now() > self.deadline {
            return Err("the search is larger than Guard reads in one step".to_owned());
        }
        match self.kind(path) {
            Some(Kind::File) => {}
            Some(Kind::Dir) => return Err("Is a directory".to_owned()),
            None => return Err("No such file or directory".to_owned()),
        }
        let limit = MAX_FILE_BYTES.min(remaining as u64);
        open_read(path, self, limit).map_err(|error| {
            if error.kind() == std::io::ErrorKind::InvalidData {
                INPUT_TOO_LARGE.to_owned()
            } else {
                "Permission denied".to_owned()
            }
        })
    }
}

/// Whether a name in `path` could be another spelling of a different entry:
/// an 8.3 short name holds `~`, a stream name holds `:`, and Windows drops a
/// trailing dot or space (`.git.` is `.git`).
fn may_be_alias(path: &Path) -> bool {
    path.components().any(|part| match part {
        Component::Normal(name) => {
            let name = name.to_string_lossy();
            name.contains('~') || name.contains(':') || name.ends_with('.') || name.ends_with(' ')
        }
        _ => false,
    })
}

/// Whether `path`, under `root`, is one the sandbox copy would leave out:
/// anything outside the root, Git metadata, or a credential file.
fn withheld_under(path: &Path, root: &Path, patterns: &[Regex]) -> bool {
    let Ok(relative) = path.strip_prefix(root) else {
        return true;
    };
    if relative
        .components()
        .any(|part| part.as_os_str().eq_ignore_ascii_case(".git"))
    {
        return true;
    }
    let text = relative
        .components()
        .map(|part| part.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/");
    patterns.iter().any(|pattern| pattern.is_match(&text))
}

/// Bound the read on the opened handle, even if the file grows after metadata.
fn read_bounded(file: std::fs::File, limit: u64) -> std::io::Result<Vec<u8>> {
    use std::io::{Error, ErrorKind, Read};
    let too_large = || Error::new(ErrorKind::InvalidData, INPUT_TOO_LARGE);
    if file.metadata()?.len() > limit {
        return Err(too_large());
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(too_large());
    }
    Ok(bytes)
}

/// Open by a path whose every folder holds no link, refuse a file with a
/// second hard link, and check the handle still lands inside the root.
#[cfg(windows)]
fn open_read(path: &Path, fs: &Fs, limit: u64) -> std::io::Result<Vec<u8>> {
    let denied = || std::io::Error::from(std::io::ErrorKind::PermissionDenied);
    // Both the resolved name and the opened handle's own name are checked:
    // the file may have been swapped for a link to a withheld one after
    // `Fs::kind` looked at it, or be spelled by its 8.3 short name.
    let canonical = std::fs::canonicalize(path)?;
    if fs.withheld_resolved(&canonical) {
        return Err(denied());
    }
    let file = guard_runtime_windows_process::open_bound_regular_file(&canonical)?;
    if fs.withheld_resolved(&guard_runtime_windows_process::handle_final_path(&file)?) {
        return Err(denied());
    }
    read_bounded(file, limit)
}

/// Open without following a final link and refuse a file with a second hard
/// link; folders above were checked by [`Fs::kind`].
#[cfg(unix)]
fn open_read(path: &Path, _fs: &Fs, limit: u64) -> std::io::Result<Vec<u8>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
    }
    read_bounded(file, limit)
}

/// Shared by every stage of one plan.
pub(crate) struct Ctx<'a> {
    pub fs: &'a Fs,
    pub cwd: &'a Path,
}

impl Ctx<'_> {
    /// The inputs a tool names, or its standard input when it names none.
    /// Errors are printed as `program: word: reason`.
    pub(crate) fn inputs(
        &self,
        program: &str,
        files: &[String],
        stdin: &[u8],
        output: &mut Output,
    ) -> Vec<(String, Vec<u8>)> {
        if files.is_empty() {
            return vec![(String::new(), stdin.to_vec())];
        }
        let mut read = Vec::new();
        let mut held = 0usize;
        for word in files {
            let remaining = MAX_INPUT_TOTAL.saturating_sub(held);
            let result = if word == "-" {
                if stdin.len() > remaining {
                    Err(INPUT_TOO_LARGE.to_owned())
                } else {
                    Ok(stdin.to_vec())
                }
            } else {
                match self.fs.resolve(self.cwd, word) {
                    Some(path) => self.fs.read_with_limit(&path, remaining),
                    None => Err("No such file or directory".to_owned()),
                }
            };
            match result {
                Ok(bytes) => {
                    held += bytes.len();
                    read.push((word.clone(), bytes));
                }
                Err(reason) => {
                    output.error(&format!("{program}: {word}: {reason}"));
                    output.status = 1;
                    if reason == INPUT_TOO_LARGE {
                        // Do not let a downstream stage hide an incomplete input.
                        output.overflow = true;
                        break;
                    }
                }
            }
        }
        read
    }
}

/// The lines of `bytes`, without their newlines.
pub(crate) fn lines(bytes: &[u8]) -> Vec<&[u8]> {
    let mut lines: Vec<&[u8]> = bytes.split(|byte| *byte == b'\n').collect();
    if bytes.is_empty() || bytes.ends_with(b"\n") {
        lines.pop();
    }
    lines
}

/// Run one program of a plan on `stdin`.
pub(crate) fn tool(argv: &[String], stdin: &[u8], ctx: &Ctx<'_>) -> Output {
    let Some((program, words)) = argv.split_first() else {
        return Output {
            status: 2,
            ..Output::default()
        };
    };
    match program.as_str() {
        "grep" => search::grep(words, stdin, ctx),
        "rg" => search::rg(words, stdin, ctx),
        "find" => search::find(words, ctx),
        "xargs" => xargs(words, stdin, ctx),
        _ => text::tool(program, words, stdin, ctx),
    }
}

/// `xargs [-r] [-n N] program words...`: the names on standard input become
/// file words of the program.
fn xargs(words: &[String], stdin: &[u8], ctx: &Ctx<'_>) -> Output {
    let mut output = Output::default();
    let mut index = 0;
    let mut skip_empty = false;
    let mut per_run = usize::MAX;
    while let Some(word) = words.get(index) {
        match word.as_str() {
            "-r" | "--no-run-if-empty" => {
                skip_empty = true;
                index += 1;
            }
            "-n" => {
                per_run = words
                    .get(index + 1)
                    .and_then(|count| count.parse().ok())
                    .filter(|count| *count > 0)
                    .unwrap_or(1);
                index += 2;
            }
            _ => break,
        }
    }
    let text = String::from_utf8_lossy(stdin);
    if text.contains(['\'', '"', '\\']) {
        output.error("xargs: unmatched quote; by default quotes are special to xargs");
        output.status = 1;
        return output;
    }
    let names: Vec<String> = text.split_whitespace().map(str::to_owned).collect();
    let command = &words[index.min(words.len())..];
    if names.is_empty() {
        if skip_empty {
            return output;
        }
        let run = tool(command, b"", ctx);
        return merge(output, run);
    }
    for batch in names.chunks(per_run) {
        let mut argv = command.to_vec();
        argv.extend(batch.iter().cloned());
        let run = tool(&argv, b"", ctx);
        output = merge(output, run);
    }
    output
}

fn merge(mut output: Output, run: Output) -> Output {
    output.overflow |= run.overflow;
    output.out(&run.stdout);
    output.stderr.extend_from_slice(&run.stderr);
    // GNU xargs ends 123 when any run ends 1 to 125.
    if (1..=125).contains(&run.status) {
        output.status = 123;
    } else if run.status != 0 && output.status == 0 {
        output.status = run.status;
    }
    output
}

/// Run a plan's stages as a pipe: each stage reads what the one before
/// printed, and the plan ends with the last stage's status.
pub(crate) fn run(stages: &[Vec<String>], cwd: &Path, root: &Path) -> Result<Output, String> {
    let fs = Fs::new(root)?;
    let ctx = Ctx { fs: &fs, cwd };
    let mut stdin = Vec::new();
    let mut result = Output::default();
    for stage in stages {
        let output = tool(stage, &stdin, &ctx);
        result.stderr.extend_from_slice(&output.stderr);
        result.status = output.status;
        stdin = output.stdout;
        if output.overflow {
            let program = stage.first().map_or("", String::as_str);
            result
                .stderr
                .extend_from_slice(format!("{program}: {TOO_LARGE}\n").as_bytes());
            result.status = 1;
            break;
        }
    }
    result.stdout = stdin;
    Ok(result)
}

fn depth_below(cwd: &Path, root: &Path) -> Option<usize> {
    let inside = cwd.strip_prefix(root).ok()?;
    inside
        .components()
        .all(|part| matches!(part, Component::Normal(_)))
        .then(|| inside.components().count())
}

fn plan(input: &Value) -> Result<Output, String> {
    let invalid = || "Invalid workspace reader plan.".to_owned();
    let stages: Vec<Vec<String>> =
        serde_json::from_value(input.get("stages").cloned().ok_or_else(invalid)?)
            .map_err(|_| invalid())?;
    // Both sides are canonical, so the containment check compares one
    // spelling of each folder.
    let canonical = |key: &str| {
        let path = input.get(key).and_then(Value::as_str).ok_or_else(invalid)?;
        std::fs::canonicalize(path).map_err(|_| invalid())
    };
    let root = canonical("root")?;
    let cwd = canonical("cwd")?;
    let depth = depth_below(&cwd, &root).ok_or_else(invalid)?;
    if !reader_step::admits(&stages, |word| reader_step::inside_or_pattern(word, depth)) {
        return Err(invalid());
    }
    run(&stages, &cwd, &root)
}

/// Resident `read_workspace`: run a reader plan and return what it printed.
pub(crate) fn read(input: &Value) -> Value {
    match plan(input) {
        Ok(output) => {
            let answer = json!({
                "value": {
                    "stdout": String::from_utf8_lossy(&output.stdout),
                    "stderr": String::from_utf8_lossy(&output.stderr),
                    "status": output.status,
                }
            });
            // An answer the resident could not send would fail the step as
            // "not started"; say plainly that it was too large instead.
            if serde_json::to_vec(&answer).map_or(usize::MAX, |bytes| bytes.len()) > MAX_REPLY {
                return json!({
                    "value": {
                        "stdout": "",
                        "stderr": format!("{TOO_LARGE}\n"),
                        "status": 1,
                    }
                });
            }
            answer
        }
        Err(message) => json!({
            "reason_code": "pytest_restricted_invalid_command",
            "message": message,
        }),
    }
}

#[cfg(test)]
#[path = "windows_workspace_read_tests.rs"]
mod tests;
