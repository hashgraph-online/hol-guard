//! The steps of one boxed list, run against the layer's copy of the
//! workspace. Every path a plan names is a live one; each is turned into its
//! place in the copy here, and nothing in this file writes the live tree. A
//! scratch log in the profile's temporary folder is outside the workspace and
//! is written where it is.
use super::output::{print, Filter, Sinks};
use super::{failed, invalid, unavailable, Refusal};
use crate::windows_readonly::box_run::{Ended, Prepared, Unran, Withholding, READS_A_PROGRAM};
use guard_command::saved_file_steers_harness;
use guard_contained_process::box_layer::{Folder, Layer};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};

#[path = "windows_box_files.rs"]
mod files;
#[path = "windows_box_saves.rs"]
pub(super) mod saves;

const REPARSE_POINT: u32 = 0x400;
const READ_ONLY: u32 = 0x1;

pub(super) struct Steps<'a> {
    pub(super) root: &'a Path,
    pub(super) layer: &'a Layer,
    pub(super) withholding: &'a Withholding,
    /// One per run step, in order.
    pub(super) runs: std::vec::IntoIter<Prepared>,
    /// Whether a step so far may have changed the copy.
    pub(super) changed: bool,
    /// Whether a program of the list was started.
    pub(super) started: bool,
    /// Whether a `cd` found no folder. Every later step was planned for it, and
    /// only a printed line does not depend on where it runs.
    pub(super) lost: bool,
}

impl Steps<'_> {
    /// Runs the whole list and returns the status it ends with.
    pub(super) fn run(&mut self, steps: &[Value], sinks: &mut Sinks<'_>) -> Result<i32, Refusal> {
        let mut status = 0;
        let mut saved = None;
        for step in steps {
            match step["link"].as_str() {
                Some("and") if status != 0 => {
                    // The run it leaves out was prepared like the others.
                    if step["kind"] == "run" {
                        self.runs.next();
                    }
                    continue;
                }
                // Only a printed line is planned behind `||`.
                Some("or") if !matches!(step["kind"].as_str(), Some("print" | "status")) => {
                    return Err(invalid());
                }
                Some("or") if status == 0 => continue,
                Some("first" | "and" | "then" | "or") => {}
                _ => return Err(invalid()),
            }
            if self.lost && !matches!(step["kind"].as_str(), Some("print" | "status")) {
                return Err(failed("A folder the command changed to is not there"));
            }
            let words = || step["text"].as_str().ok_or_else(invalid);
            status = match step["kind"].as_str() {
                Some("enter") => self.enter(step, sinks)?,
                Some("print") => {
                    sinks.out(words()?.as_bytes());
                    0
                }
                // `$?` is the status of the step before this one.
                Some("status") => {
                    let parts = step["parts"].as_array().ok_or_else(invalid)?;
                    let parts: Option<Vec<&str>> = parts.iter().map(Value::as_str).collect();
                    let line = parts.ok_or_else(invalid)?.join(&status.to_string());
                    sinks.out(line.as_bytes());
                    0
                }
                Some("fail") => {
                    sinks.err(words()?.as_bytes());
                    let status = step["status"].as_i64().unwrap_or(0);
                    i32::try_from(status)
                        .ok()
                        .filter(|status| (1..256).contains(status))
                        .ok_or_else(invalid)?
                }
                Some("save") => {
                    saved = Some(status);
                    0
                }
                Some("exit") => return saved.ok_or_else(invalid),
                Some("list") => self.list(&path(step, "directory")?, sinks)?,
                Some("remove") => self.remove(step, sinks)?,
                Some("files") => {
                    let step = serde_json::from_value(step["step"].clone());
                    self.files(&step.map_err(|_| invalid())?, sinks)?
                }
                Some("read") => self.read(step, sinks)?,
                Some("run") => self.start(step, sinks)?,
                _ => return Err(invalid()),
            };
        }
        Ok(status)
    }

    /// The place of a live path in the copy. The folder it is in has to be
    /// there and be a real folder of the copy.
    fn entry(&self, live: &Path) -> Result<PathBuf, Refusal> {
        let copy = self.layer.inside(live).ok_or_else(invalid)?;
        let root = self.layer.inside(self.root).ok_or_else(invalid)?;
        let relative = self.relative(live)?;
        if relative.as_os_str().is_empty() || relative.iter().any(git_name) {
            return Err(invalid());
        }
        let name = copy.file_name().ok_or_else(invalid)?.to_owned();
        let parent = copy
            .parent()
            .and_then(|parent| parent.canonicalize().ok())
            .ok_or_else(invalid)?;
        let root = root.canonicalize().map_err(|_| invalid())?;
        if !parent.starts_with(&root) {
            return Err(invalid());
        }
        Ok(parent.join(name))
    }

    fn relative(&self, live: &Path) -> Result<PathBuf, Refusal> {
        let root = self.layer.inside(self.root).ok_or_else(invalid)?;
        let copy = self.layer.inside(live).ok_or_else(invalid)?;
        copy.strip_prefix(&root)
            .map(Path::to_path_buf)
            .map_err(|_| invalid())
    }

    /// `cd`: whether the folder is still there after the steps before it.
    fn enter(&mut self, step: &Value, sinks: &mut Sinks<'_>) -> Result<i32, Refusal> {
        let live = path(step, "directory")?;
        let folder = shown(&live).replace('\\', "/");
        match self.layer.folder(&live) {
            Folder::There => {}
            Folder::Gone => {
                self.lost = true;
                sinks.err(format!("bash: cd: {folder}: No such file or directory\n").as_bytes());
                return Ok(1);
            }
            Folder::Unsure => {
                return Err(failed(
                    "Guard could not tell whether a folder the command changes to is there",
                ))
            }
        }
        if step["announce"] == true {
            sinks.out(format!("{folder}\n").as_bytes());
        }
        Ok(0)
    }

    /// `ls` as it prints to a pipe. Names the copy leaves out are read from
    /// the live folder, so they are listed as they would be there.
    fn list(&self, live: &Path, sinks: &mut Sinks<'_>) -> Result<i32, Refusal> {
        let copy = self.layer.inside(live).ok_or_else(invalid)?;
        let relative = self.relative(live)?;
        let mut names = BTreeSet::new();
        let mut keep = |name: std::ffi::OsString| {
            let name = name.to_string_lossy().into_owned();
            if !name.starts_with('.') {
                names.insert(name);
            }
        };
        match std::fs::read_dir(&copy) {
            Ok(entries) => {
                for entry in entries.flatten() {
                    keep(entry.file_name());
                }
            }
            Err(error) => {
                let message = reason(&error);
                sinks.err(format!("ls: cannot access '{}': {message}\n", shown(live)).as_bytes());
                return Ok(2);
            }
        }
        for entry in std::fs::read_dir(live).into_iter().flatten().flatten() {
            if self.withholding.names(&relative.join(entry.file_name())) {
                keep(entry.file_name());
            }
        }
        let lines: String = names.iter().map(|name| format!("{name}\n")).collect();
        sinks.out(lines.as_bytes());
        Ok(0)
    }

    /// Guard's own reader. Until something has changed the copy, the live
    /// folder answers, which still has the names the copy leaves out.
    fn read(&self, step: &Value, sinks: &mut Sinks<'_>) -> Result<i32, Refusal> {
        let cwd = path(step, "cwd")?;
        let (cwd, root) = if self.changed {
            (
                self.layer.inside(&cwd).ok_or_else(invalid)?,
                self.layer.inside(self.root).ok_or_else(invalid)?,
            )
        } else {
            (cwd, self.root.to_path_buf())
        };
        let answer = crate::windows_workspace_read::read(&json!({
            "stages": step["stages"],
            "cwd": cwd,
            "root": root,
        }));
        let value = &answer["value"];
        let (Some(stdout), Some(stderr), Some(status)) = (
            value["stdout"].as_str(),
            value["stderr"].as_str(),
            value["status"].as_i64(),
        ) else {
            return Err(failed("Guard could not read the workspace for this step"));
        };
        let ended = Ended {
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
            status: i32::try_from(status).unwrap_or(2),
            cut_short: None,
        };
        let filter = Filter::read(step.get("output")).map_err(|()| invalid())?;
        Ok(print(ended, streams(step)?, filter.as_ref(), sinks))
    }

    fn start(&mut self, step: &Value, sinks: &mut Sinks<'_>) -> Result<i32, Refusal> {
        let prepared = self.runs.next().ok_or_else(invalid)?;
        let stderr = streams(step)?;
        let filter = Filter::read(step.get("output")).map_err(|()| invalid())?;
        let scratch = step["scratch_log"].as_bool().unwrap_or(false);
        let redirect = match &step["redirect"] {
            Value::Null if scratch => return Err(invalid()),
            Value::Null => None,
            Value::String(file) => {
                if filter.as_ref().is_some_and(|filter| !filter.report_only()) {
                    return Err(invalid());
                }
                Some(PathBuf::from(file))
            }
            _ => return Err(invalid()),
        };
        self.changed = true;
        // The shell opens the file before the program starts, so an earlier
        // file of that name is empty while it runs.
        if let Some(file) = &redirect {
            let entry = self.redirected(file, scratch)?;
            if let Err(error) = std::fs::write(&entry, b"") {
                complain(file, &error, sinks);
                return Ok(filter.map_or(1, |filter| filter.report(1, sinks)));
            }
        }
        let copy = self.layer.inside(self.root).ok_or_else(invalid)?;
        let merged = stderr == "merge" || filter.as_ref().is_some_and(Filter::merges);
        let ended = prepared.run_on(self.root, &copy, merged);
        let ended = match ended {
            Ok(ended) => ended,
            // The list may be asked about again: nothing of it has run.
            Err(Unran::NotStarted(error)) if !self.started => {
                return Err(unavailable(&error.message));
            }
            Err(Unran::NotStarted(error) | Unran::Ended(error)) => return Err(error.into()),
        };
        self.started = true;
        // It was stopped halfway, so what it wrote so far is not its result.
        if let Some(why) = ended.cut_short {
            sinks.out(&ended.stdout);
            sinks.err(&ended.stderr);
            return Err(Refusal {
                again: why == READS_A_PROGRAM,
                ..failed(why)
            });
        }
        let Some(file) = &redirect else {
            return Ok(print(ended, stderr, filter.as_ref(), sinks));
        };
        let status = ended.status;
        let mut text = Vec::new();
        print(
            ended,
            stderr,
            None,
            &mut Sinks {
                stdout: &mut text,
                stderr: &mut *sinks.stderr,
            },
        );
        // Judged again: the run's changes are in the copy now.
        let entry = self.redirected(file, scratch)?;
        let status = saved(file, &entry, &text, status, sinks);
        Ok(filter.map_or(status, |filter| filter.report(status, sinks)))
    }

    /// The file `> file` writes: a plain file with one name, or a name not
    /// taken yet.
    fn redirected(&self, file: &Path, scratch: bool) -> Result<PathBuf, Refusal> {
        let entry = if scratch {
            scratch_log(file).ok_or_else(invalid)?
        } else {
            self.entry(file)?
        };
        match std::fs::symlink_metadata(&entry) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(entry),
            Ok(found) if found.is_file() && !linked(&found) && one_name(&entry) => Ok(entry),
            _ => Err(invalid()),
        }
    }

    /// `rm [-r] [-f]` in the copy.
    fn remove(&mut self, step: &Value, sinks: &mut Sinks<'_>) -> Result<i32, Refusal> {
        let (Some(paths), Some(recursive), Some(force)) = (
            step["paths"].as_array().filter(|paths| !paths.is_empty()),
            step["recursive"].as_bool(),
            step["force"].as_bool(),
        ) else {
            return Err(invalid());
        };
        self.changed = true;
        let mut status = 0;
        for named in paths {
            let live = PathBuf::from(named.as_str().ok_or_else(invalid)?);
            // An earlier removal may have taken the folder this one is in.
            let gone = self
                .layer
                .inside(&live)
                .is_some_and(|copy| copy.parent().is_some_and(|parent| !parent.exists()));
            let removed = if gone {
                Err(io::Error::from(io::ErrorKind::NotFound))
            } else {
                remove_entry(&self.entry(&live)?, recursive)
            };
            let error = match removed {
                Ok(()) => continue,
                Err(error) if error.kind() == io::ErrorKind::NotFound && force => continue,
                Err(error) => reason(&error),
            };
            sinks.err(format!("rm: cannot remove '{}': {error}\n", shown(&live)).as_bytes());
            status = 1;
        }
        Ok(status)
    }
}

/// Puts a run's output in the file it was redirected to. Output that is lost is
/// a failure, whatever `status` the run had.
pub(super) fn saved(
    file: &Path,
    entry: &Path,
    text: &[u8],
    status: i32,
    sinks: &mut Sinks<'_>,
) -> i32 {
    match std::fs::write(entry, text) {
        Ok(()) => status,
        Err(error) => {
            complain(file, &error, sinks);
            1
        }
    }
}

fn remove_entry(entry: &Path, recursive: bool) -> io::Result<()> {
    let found = std::fs::symlink_metadata(entry)?;
    if linked(&found) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if !found.is_dir() {
        writable(entry, &found)?;
        return std::fs::remove_file(entry);
    }
    if !recursive {
        return Err(io::ErrorKind::IsADirectory.into());
    }
    for child in std::fs::read_dir(entry)? {
        remove_entry(&child?.path(), true)?;
    }
    writable(entry, &found)?;
    std::fs::remove_dir(entry)
}

/// Clears the attribute that keeps Windows from removing an entry. The copy
/// holds no file with a second name.
fn writable(entry: &Path, found: &std::fs::Metadata) -> io::Result<()> {
    if found.file_attributes() & READ_ONLY == 0 {
        return Ok(());
    }
    let mut permissions = found.permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(false);
    std::fs::set_permissions(entry, permissions)
}

fn path(step: &Value, name: &str) -> Result<PathBuf, Refusal> {
    step[name].as_str().map(PathBuf::from).ok_or_else(invalid)
}

fn streams(step: &Value) -> Result<&str, Refusal> {
    step["stderr"]
        .as_str()
        .filter(|name| ["keep", "merge", "discard"].contains(name))
        .ok_or_else(invalid)
}

/// Windows drops trailing dots and spaces and compares without case.
fn git_name(part: &std::ffi::OsStr) -> bool {
    part.to_string_lossy()
        .trim_end_matches(['.', ' '])
        .eq_ignore_ascii_case(".git")
}

fn linked(found: &std::fs::Metadata) -> bool {
    found.file_attributes() & REPARSE_POINT != 0
}

/// A file with a second name could be reached from outside the folder.
fn one_name(entry: &Path) -> bool {
    guard_runtime_windows_process::is_single_link_file(entry).unwrap_or(false)
}

/// A live path without the prefix `canonicalize` adds.
fn shown(path: &Path) -> String {
    let text = path.to_string_lossy();
    text.strip_prefix(r"\\?\").unwrap_or(&text).to_owned()
}

fn complain(file: &Path, error: &io::Error, sinks: &mut Sinks<'_>) {
    let name = file.file_name().unwrap_or_default().to_string_lossy();
    sinks.err(format!("bash: {name}: {}\n", reason(error)).as_bytes());
}

fn reason(error: &io::Error) -> &'static str {
    match error.kind() {
        io::ErrorKind::NotFound => "No such file or directory",
        io::ErrorKind::IsADirectory => "Is a directory",
        io::ErrorKind::AlreadyExists => "File exists",
        io::ErrorKind::PermissionDenied => "Permission denied",
        _ => "Input/output error",
    }
}

/// The planner proved the folder is the profile's temporary one. It has to be
/// the one folder `TEMP` and `TMP` both name now as well.
fn scratch_log(file: &Path) -> Option<PathBuf> {
    let folder = |name: &str| std::fs::canonicalize(std::env::var_os(name)?).ok();
    let (temporary, name) = (folder("TEMP")?, file.file_name()?);
    let parent = std::fs::canonicalize(file.parent()?).ok()?;
    let plain = file.is_absolute() && !name.to_string_lossy().starts_with('.');
    (plain && parent == temporary && folder("TMP")? == temporary).then(|| temporary.join(name))
}

/// The folder of a saved file that is checked against the root. Only a list
/// the box runs whole may save into a folder it makes first: the planner found
/// the step that makes it, so the nearest folder that is there is the one.
pub(crate) fn save_folder(file: &Path, boxed: bool) -> Option<&Path> {
    let absent = |folder: &Path| {
        std::fs::symlink_metadata(folder)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    };
    file.ancestors()
        .skip(1)
        .find(|folder| !boxed || !absent(folder))
}

/// Whether `step` saves its output where the copy has no place for it, or in a
/// file an agent reads as instructions.
pub(super) fn saves_past(step: &Value, root: &Path, withholding: &Withholding) -> bool {
    step["scratch_log"] != true
        && step["redirect"].as_str().is_some_and(|file| {
            !Path::new(file)
                .strip_prefix(root)
                .is_ok_and(|file| !withholding.names(file) && !saved_file_steers_harness(file))
        })
}
