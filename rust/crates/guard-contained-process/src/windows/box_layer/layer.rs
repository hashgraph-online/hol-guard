//! Copying the live roots into a private directory.
use super::change_set::{folded, survey, Meter, Tree};
use super::stale::{self, Held};
use super::{git_data, Hold, Result, Withhold};
use crate::bound_fs::{copy_digested, identity, Directory, Identity};
use crate::windows::publish_changes::{aliased, linked};
use crate::windows::tree_files::{self, Bytes};
use guard_runtime_windows_process::{create_owner_only_directory, is_single_link_handle};
use guard_undo_journal::{Budget, Limit};
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

const REPARSE_POINT: u32 = 0x400;

pub(super) struct Root {
    pub(super) live: PathBuf,
    /// The live root when it was copied, so another directory put in its
    /// place is not written.
    pub(super) identity: Identity,
    pub(super) copy: PathBuf,
    pub(super) before: Tree,
    /// Links, and files with a second name, that the copy was made without.
    left_out: BTreeSet<String>,
}

impl Root {
    /// Whether `path` is a name that was left out, or lies below one.
    pub(super) fn left_out(&self, path: &Path) -> bool {
        !self.left_out.is_empty()
            && path
                .ancestors()
                .any(|name| self.left_out.contains(&folded(name)))
    }
}

/// What is at `relative` in `root`, looked up one folder at a time. A file or
/// a link on the way also makes the rest of the path impossible to find, and
/// that does not show that a folder was removed.
fn walked(root: &Path, relative: &Path) -> Folder {
    let mut path = root.to_path_buf();
    let steps = relative.components().map(|part| part.as_os_str());
    for step in std::iter::once(OsStr::new("")).chain(steps) {
        if !step.is_empty() {
            path.push(step);
        }
        match path.symlink_metadata() {
            Ok(found) if found.is_dir() && found.file_attributes() & REPARSE_POINT == 0 => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound && path != root => {
                return Folder::Gone;
            }
            _ => return Folder::Unsure,
        }
    }
    Folder::There
}

/// What a `cd` finds in the layer. See [`Layer::folder`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Folder {
    There,
    /// A step removed it, or it is not in the live workspace either.
    Gone,
    /// The copy was made without it, something else has its name or the name
    /// of a folder it is in, or it could not be looked up.
    Unsure,
}

/// Private copies of a run's writable roots. Dropping it deletes them. A
/// process that ends without dropping it leaves them for the next
/// [`Layer::stage`] to delete.
pub struct Layer {
    directory: PathBuf,
    held: Option<Held>,
    pub(super) roots: Vec<Root>,
    pub(super) budget: Budget,
    pub(super) protected: fn(&Path) -> bool,
}

impl Drop for Layer {
    fn drop(&mut self) {
        // An open file would keep its folder.
        drop(self.held.take());
        // Removes a link itself, never what it leads to.
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

impl Layer {
    /// Copies `live` roots into a new owner-only directory in `scratch`. A
    /// root inside another one is part of that one's copy. `withhold` names
    /// what stays out, relative to its root; `.git` always does. A link and a
    /// file with a second name stay out too: what they lead to may be withheld
    /// or outside the root. One budget covers all roots.
    pub fn stage(
        scratch: &Path,
        live: &[PathBuf],
        withhold: Withhold<'_>,
        budget: Budget,
    ) -> Result<Layer> {
        if live.is_empty() || live.iter().any(|root| below(scratch, root).is_some()) {
            return Err(Hold::NotLayerable);
        }
        stale::sweep(scratch, stale::AGE);
        let mut entropy = [0u8; stale::ENTROPY];
        getrandom::fill(&mut entropy).map_err(io::Error::other)?;
        let directory = scratch.join(stale::name(&entropy));
        if !create_owner_only_directory(&directory)? {
            return Err(Hold::NotLayerable);
        }
        let mut layer = Layer {
            directory,
            held: None,
            roots: Vec::new(),
            budget,
            protected: |_| false,
        };
        layer.held = Some(Held::new(&layer.directory)?);
        let mut meter = Meter::new(&budget);
        for (index, root) in live.iter().enumerate() {
            let inside_another = live.iter().enumerate().any(|(other, outer)| {
                other != index
                    && below(root, outer).is_some()
                    // Of two spellings of one root, the first is kept.
                    && (other < index || below(outer, root).is_none())
            });
            if inside_another {
                continue;
            }
            let source = Directory::open(root).map_err(|_| Hold::NotLayerable)?;
            let copy = layer.directory.join(index.to_string());
            std::fs::create_dir(&copy)?;
            let (before, left_out) = copy_root(&source, &copy, withhold, &mut meter)?;
            layer.roots.push(Root {
                live: root.clone(),
                identity: identity(source.handle())?,
                copy,
                before,
                left_out,
            });
        }
        Ok(layer)
    }

    /// Where a live path is inside the layer: the working directory a run
    /// starts in. `None` for a path outside every root.
    pub fn inside(&self, live: &Path) -> Option<PathBuf> {
        self.roots
            .iter()
            .find_map(|root| Some(root.copy.join(below(live, &root.live)?)))
    }

    /// Whether the folder at a live path is in the layer. One that is missing
    /// is only called gone when the copy held it at first or the live
    /// workspace has nothing there.
    pub fn folder(&self, live: &Path) -> Folder {
        let Some((root, relative)) = self
            .roots
            .iter()
            .find_map(|root| Some((root, below(live, &root.live)?)))
        else {
            return Folder::Unsure;
        };
        match walked(&root.copy, &relative) {
            Folder::Gone
                if !root.before.holds_directory(&relative)
                    && walked(&root.live, &relative) != Folder::Gone =>
            {
                Folder::Unsure
            }
            found => found,
        }
    }

    /// How many links and files with a second name the copies are without.
    pub fn left_out(&self) -> usize {
        self.roots.iter().map(|root| root.left_out.len()).sum()
    }

    /// Names, relative to a root, a run may read but not make, change or
    /// remove: one such change refuses the whole copy-back.
    pub fn protecting(mut self, protected: fn(&Path) -> bool) -> Layer {
        self.protected = protected;
        self
    }

    pub(super) fn meter(&self) -> Meter {
        Meter::new(&self.budget)
    }

    /// What the run left in `root`'s copy.
    pub(super) fn after(&self, root: &Root, meter: &mut Meter) -> Result<Tree> {
        survey(&root.copy, meter)
    }
}

/// `path` relative to `root`, when it is `root` or inside it. Compared as
/// Windows compares names, and only on the text: a path that names `..` is
/// never inside.
fn below(path: &Path, root: &Path) -> Option<PathBuf> {
    let parts = |path: &Path| -> Option<Vec<OsString>> {
        path.components()
            .filter(|part| *part != Component::CurDir)
            .map(|part| (part != Component::ParentDir).then(|| part.as_os_str().to_os_string()))
            .collect()
    };
    let (path, root) = (parts(path)?, parts(root)?);
    let same = |(left, right): (&OsString, &OsString)| left.eq_ignore_ascii_case(right);
    (path.len() >= root.len() && path.iter().zip(&root).all(same))
        .then(|| path[root.len()..].iter().collect())
}

/// Copies one root and returns what the copy holds and which links and files
/// with a second name it is without. Every file is read through a bound open
/// that refuses links, and the digest is of the bytes that were written.
fn copy_root(
    source: &Directory,
    copy: &Path,
    withhold: Withhold<'_>,
    meter: &mut Meter,
) -> Result<(Tree, BTreeSet<String>)> {
    let mut tree = Tree::default();
    let mut left_out = BTreeSet::new();
    let mut files = Vec::new();
    let mut pending = vec![PathBuf::from(".")];
    while let Some(directory) = pending.pop() {
        for (name, metadata) in source
            .listed(&directory, meter.entries_left())
            .map_err(|error| meter.weigh(error))?
        {
            let child = match directory == Path::new(".") {
                true => PathBuf::from(&name),
                false => directory.join(&name),
            };
            if withhold(&child) || git_data(&child) {
                continue;
            }
            meter.entry()?;
            // A name the copy could not hold under the same spelling.
            if aliased(&name) {
                return Err(Hold::NotLayerable);
            }
            // The box could write through it, and it hides what it names.
            if linked(&metadata) {
                left_out.insert(folded(&child));
                continue;
            }
            if metadata.is_dir() {
                std::fs::create_dir(copy.join(&child))?;
                tree.directory(child.clone())?;
                pending.push(child);
            } else if metadata.is_file() {
                files.push(child);
            } else {
                return Err(Hold::NotLayerable);
            }
        }
    }
    let bytes = meter.bytes();
    let copied = tree_files::each(&files, |file| {
        meter.in_time()?;
        copy_file(&source, file, &copy.join(file), &bytes, meter)
    })?;
    meter.spend(bytes);
    source.verify()?;
    for (file, copied) in files.into_iter().zip(copied) {
        match copied {
            Some((len, digest)) => tree.file(file, len, digest)?,
            None => {
                left_out.insert(folded(&file));
            }
        }
    }
    Ok((tree, left_out))
}

/// The size and digest of what was copied, or `None` for a file with a second
/// name, which is left out and costs no bytes, whatever its size.
fn copy_file(
    source: &Directory,
    path: &Path,
    target: &Path,
    bytes: &Bytes,
    meter: &Meter,
) -> Result<Option<(u64, String)>> {
    let weigh = |error| meter.weigh(error);
    let mut file = source.open_below(path).map_err(weigh)?;
    if !is_single_link_handle(&file).map_err(weigh)? {
        return Ok(None);
    }
    let len = file.metadata()?.len();
    let size = usize::try_from(len)
        .ok()
        .filter(|size| bytes.take(*size))
        .ok_or(Hold::OverBudget(Limit::Bytes))?;
    let digest = copy_digested(&mut file, size, target).map_err(weigh)?;
    Ok(Some((len, digest)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_is_placed_below_its_root_in_any_letter_case() {
        let root = Path::new(r"C:\work\app");
        for (path, expected) in [
            (r"C:\work\app", Some("")),
            (r"c:\WORK\App\src\a.rs", Some(r"src\a.rs")),
            (r"C:/work/app/src", Some("src")),
            (r"C:\work\app2", None),
            (r"C:\work", None),
            (r"D:\work\app", None),
            (r"C:\work\app\..\other", None),
        ] {
            assert_eq!(
                below(Path::new(path), root),
                expected.map(PathBuf::from),
                "{path}"
            );
        }
    }
}
