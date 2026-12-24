//! `mkdir`, `touch`, `cp`, `mv` and a file written by `echo` or `cat`, carried
//! out in the layer's copy. No program starts, and what a step cannot do ends
//! with the line and the status the program itself would give.
use super::{complain, invalid, linked, one_name, reason, shown, Refusal, Sinks, Steps};
use guard_command::pretool::windows_workspace::FileStep;
use std::fs;
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};

/// Why one operand was left as it was.
type Failed = String;

impl Steps<'_> {
    pub(super) fn files(&mut self, step: &FileStep, sinks: &mut Sinks<'_>) -> Result<i32, Refusal> {
        self.changed = true;
        let mut failed: Vec<Failed> = Vec::new();
        match step {
            FileStep::Mkdir { paths, parents } => {
                for live in paths {
                    if let Err(error) = self.make(live, *parents)? {
                        let name = shown(live);
                        failed.push(format!("mkdir: cannot create directory '{name}': {error}"));
                    }
                }
            }
            FileStep::Touch { paths } => {
                for live in paths {
                    let made = match self.place(live)? {
                        Some(entry) if fs::symlink_metadata(&entry).is_ok() => Ok(()),
                        Some(entry) => fs::write(entry, b"").map_err(|error| reason(&error)),
                        None => Err("No such file or directory"),
                    };
                    if let Err(error) = made {
                        failed.push(format!("touch: cannot touch '{}': {error}", shown(live)));
                    }
                }
            }
            FileStep::Copy {
                from,
                to,
                recursive,
                folder,
            } => {
                let copy = |from: &Path, to: &Path, _: &Path| copied(from, to, *recursive);
                failed = self.transfer("cp", from, to, *folder, &copy)?;
            }
            FileStep::Move { from, to, folder } => {
                let carry = |from: &Path, to: &Path, live: &Path| {
                    moved(from, to, &|| self.holds_withheld(live))
                };
                failed = self.transfer("mv", from, to, *folder, &carry)?;
            }
            FileStep::Write { to, text, append } => {
                let written = match self.place(to)? {
                    Some(entry) => written(&entry, text.as_bytes(), *append),
                    None => Err(ErrorKind::NotFound.into()),
                };
                if let Err(error) = written {
                    complain(to, &error, sinks);
                    return Ok(1);
                }
            }
        }
        for line in &failed {
            sinks.err(format!("{line}\n").as_bytes());
        }
        Ok(i32::from(!failed.is_empty()))
    }

    /// The place of `live` in the copy, or `None` when the folder it would be
    /// in is not there. A name reached through a link ends the list.
    fn place(&self, live: &Path) -> Result<Option<PathBuf>, Refusal> {
        let copy = self.layer.inside(live).ok_or_else(invalid)?;
        if !copy.parent().is_some_and(Path::is_dir) {
            return Ok(None);
        }
        let entry = self.entry(live)?;
        if fs::symlink_metadata(&entry).is_ok_and(|found| linked(&found)) {
            return Err(invalid());
        }
        Ok(Some(entry))
    }

    fn make(&self, live: &Path, parents: bool) -> Result<Result<(), &'static str>, Refusal> {
        let relative = self.relative(live)?;
        let depth = relative.iter().count();
        let mut folder = self.root.to_path_buf();
        for (index, name) in relative.iter().enumerate() {
            folder.push(name);
            let last = index + 1 == depth;
            if !parents && !last {
                continue;
            }
            let Some(entry) = self.place(&folder)? else {
                return Ok(Err("No such file or directory"));
            };
            match fs::symlink_metadata(&entry) {
                Ok(found) if found.is_dir() && parents => {}
                Ok(_) if last => return Ok(Err("File exists")),
                Ok(_) => return Ok(Err("Not a directory")),
                Err(_) => {
                    if let Err(error) = fs::create_dir(&entry) {
                        return Ok(Err(reason(&error)));
                    }
                }
            }
        }
        Ok(Ok(()))
    }

    /// Whether the live folder has a name the copy leaves out. The copy of
    /// such a folder looks emptier than it is.
    fn holds_withheld(&self, live: &Path) -> bool {
        let Ok(relative) = self.relative(live) else {
            return true;
        };
        fs::read_dir(live).is_ok_and(|entries| {
            entries.into_iter().any(|entry| {
                entry.map_or(true, |entry| {
                    self.withholding.names(&relative.join(entry.file_name()))
                })
            })
        })
    }

    /// Brings each of `from` to `to`, or into it when it is a folder. `carry`
    /// gets both places in the copy and the live path of the second.
    fn transfer(
        &self,
        verb: &str,
        from: &[PathBuf],
        to: &Path,
        folder: bool,
        carry: &dyn Fn(&Path, &Path, &Path) -> Result<(), &'static str>,
    ) -> Result<Vec<Failed>, Refusal> {
        let target = self.place(to)?;
        let into = target.as_deref().is_some_and(Path::is_dir);
        if from.len() > 1 && !into {
            return Ok(vec![format!(
                "{verb}: target '{}': No such directory",
                shown(to)
            )]);
        }
        let mut failed = Vec::new();
        for live in from {
            let source = match self.place(live)? {
                Some(source) if fs::symlink_metadata(&source).is_ok() => source,
                _ => {
                    let name = shown(live);
                    failed.push(format!(
                        "{verb}: cannot stat '{name}': No such file or directory"
                    ));
                    continue;
                }
            };
            let carried = match &target {
                None => Err("No such file or directory"),
                Some(_) if folder && !into && !source.is_dir() => Err("Not a directory"),
                Some(_) if into => {
                    let below = to.join(live.file_name().ok_or_else(invalid)?);
                    let entry = self.place(&below)?.ok_or_else(invalid)?;
                    carry(&source, &entry, &below)
                }
                Some(entry) => carry(&source, entry, to),
            };
            if let Err(error) = carried {
                let (name, to) = (shown(live), shown(to));
                failed.push(format!("{verb}: '{name}' to '{to}': {error}"));
            }
        }
        Ok(failed)
    }
}

/// Whether `to` is `from` or lies in it.
fn holds(from: &Path, to: &Path) -> bool {
    let (Ok(from), Some(parent)) = (from.canonicalize(), to.parent()) else {
        return true;
    };
    let same = to.canonicalize().is_ok_and(|to| to == from);
    same || parent
        .canonicalize()
        .map_or(true, |parent| parent.starts_with(&from))
}

/// Whether a file may be written at `entry`: a plain file with one name, or a
/// name that is not taken.
fn free(entry: &Path) -> io::Result<()> {
    match fs::symlink_metadata(entry) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
        Ok(found) if found.is_dir() => Err(ErrorKind::IsADirectory.into()),
        Ok(found) if linked(&found) || !one_name(entry) => Err(ErrorKind::PermissionDenied.into()),
        Ok(_) => Ok(()),
    }
}

fn written(entry: &Path, text: &[u8], append: bool) -> io::Result<()> {
    free(entry)?;
    let mut options = fs::OpenOptions::new();
    options.create(true);
    if append {
        options.append(true);
    } else {
        options.write(true).truncate(true);
    }
    options.open(entry)?.write_all(text)
}

fn copied(from: &Path, to: &Path, recursive: bool) -> Result<(), &'static str> {
    if holds(from, to) {
        return Err("It is the same entry or lies inside it");
    }
    if from.is_dir() && !recursive {
        return Err("-r not specified; omitting directory");
    }
    copy_tree(from, to).map_err(|error| reason(&error))
}

fn copy_tree(from: &Path, to: &Path) -> io::Result<()> {
    let found = fs::symlink_metadata(from)?;
    if linked(&found) {
        return Err(ErrorKind::PermissionDenied.into());
    }
    if !found.is_dir() {
        free(to)?;
        return fs::copy(from, to).map(|_| ());
    }
    match fs::symlink_metadata(to) {
        Ok(taken) if taken.is_dir() && !linked(&taken) => {}
        Ok(_) => return Err(ErrorKind::AlreadyExists.into()),
        Err(_) => fs::create_dir(to)?,
    }
    for child in fs::read_dir(from)? {
        let child = child?;
        copy_tree(&child.path(), &to.join(child.file_name()))?;
    }
    Ok(())
}

/// `withheld` tells whether the live folder at `to` has names its copy lacks.
fn moved(from: &Path, to: &Path, withheld: &dyn Fn() -> bool) -> Result<(), &'static str> {
    if holds(from, to) {
        return Err("It is the same entry or lies inside it");
    }
    if from.is_dir() {
        // A folder takes the place of an empty one, as `rename` has it.
        if let Ok(taken) = fs::symlink_metadata(to) {
            if !taken.is_dir() || linked(&taken) {
                return Err("File exists");
            }
            if withheld() || fs::remove_dir(to).is_err() {
                return Err("Directory not empty");
            }
        }
    } else {
        free(to).map_err(|error| reason(&error))?;
    }
    fs::rename(from, to).map_err(|error| reason(&error))
}
