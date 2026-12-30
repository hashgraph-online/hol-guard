//! The folders a command enters, and the names its moves give.

use std::path::PathBuf;

/// A folder a part of the command runs in.
#[derive(Clone, Default)]
pub(super) struct Place {
    /// A number of its own, 0 for the folder the command starts in.
    pub(super) number: usize,
    /// Where it is, when that is sure.
    pub(super) path: Option<PathBuf>,
    /// How many folders below the first one it is.
    pub(super) depth: usize,
}

impl Place {
    /// The place `own`, a `cd`, leads to. Only a plain name of folders that
    /// are there, none of them a link, is followed.
    pub(super) fn after(&self, own: &str, number: usize) -> Self {
        let words = super::program(own).filter(|(name, _)| name == "cd");
        let target = match words.as_ref().map(|(_, words)| words.as_slice()) {
            Some([word]) if literal_below(word) => parts(word),
            _ => Vec::new(),
        };
        let mut path = self.path.clone().filter(|_| !target.is_empty());
        for part in &target {
            path = path.map(|path| path.join(part)).filter(|path| {
                path.symlink_metadata()
                    .is_ok_and(|found| found.file_type().is_dir())
            });
        }
        Self {
            number,
            path,
            depth: self.depth + target.len(),
        }
    }
}

/// A name an `mv` gave.
pub(super) struct Spare {
    pub(super) name: String,
    /// How many of its last parts tell it apart from other names there.
    pub(super) last: usize,
    /// The number of the folder the `mv` ran in.
    pub(super) place: usize,
    /// Where the file was before the command, when that is sure.
    pub(super) origin: Option<PathBuf>,
}

impl Spare {
    /// Whether `written`, used in the folder `place`, may be this one.
    pub(super) fn is(&self, written: &str, place: &Place) -> bool {
        let (own, name) = (parts(&self.name), parts(written));
        if own == name {
            return true;
        }
        // From another folder, or past a climb or a full path, only the last
        // part is sure to be spelled the same.
        if place.number != self.place || roams(&self.name) || roams(written) {
            return ending(&own, 1) == ending(&name, 1) && !self.was(&name, place);
        }
        place.number != 0 && ending(&own, self.last) == ending(&name, self.last)
    }

    /// Whether `written` climbs back to the first folder and names the file as
    /// it was called there before it moved, as in
    /// `mv a.txt sub/ && cd sub && printf x > ../a.txt`. Were a `cd` on the way
    /// not to run, the climb would end above that folder, away from this file.
    fn was(&self, written: &[&str], place: &Place) -> bool {
        let Some(mut first) = place.path.clone() else {
            return false;
        };
        let climbs = written.iter().take_while(|part| **part == "..").count();
        if self.place != 0 || roams(&self.name) || climbs == 0 || climbs != place.depth {
            return false;
        }
        (0..climbs).for_each(|_| {
            first.pop();
        });
        let old = &written[climbs..];
        parts(&self.name) != old && self.origin == Some(first.join(old.join("/")))
    }

    /// Whether this is a folder and `written` a file that moved along in it.
    pub(super) fn holds(&self, written: &str, place: &Place) -> bool {
        self.within(written, place)
            .is_some_and(|path| path.symlink_metadata().is_ok())
    }

    /// Where `written` was before this folder, which it is in, moved.
    pub(super) fn within(&self, written: &str, place: &Place) -> Option<PathBuf> {
        let (own, name) = (parts(&self.name), parts(written));
        let rest = if place.number == self.place {
            name.strip_prefix(own.as_slice())?
        } else {
            name.as_slice()
        };
        (!rest.is_empty() && literal_below(&rest.join("/")))
            .then(|| self.origin.as_ref().map(|path| path.join(rest.join("/"))))?
    }
}

/// Whether a name is spelled out and stays below the folder it is used in.
pub(super) fn literal_below(name: &str) -> bool {
    let name = super::super::paths::unquoted(name);
    let plain = |own: char| own.is_alphanumeric() || "._-+@/ ".contains(own);
    !name.starts_with('-') && !roams(name) && name.chars().all(plain)
}

/// Whether a name may leave the folder it is used in.
fn roams(name: &str) -> bool {
    let name = super::super::paths::unquoted(name);
    name.starts_with(['/', '~', '$', '`']) || name.split('/').any(|part| part == "..")
}

pub(super) fn parts(name: &str) -> Vec<&str> {
    super::super::paths::unquoted(name)
        .split('/')
        .filter(|part| !matches!(*part, "" | "."))
        .collect()
}

fn ending<'a>(parts: &'a [&'a str], last: usize) -> &'a [&'a str] {
    &parts[parts.len().saturating_sub(last)..]
}
