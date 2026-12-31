//! The folders a command may be in, and where its moves put things.

use crate::parser_segments::shell_tokens;
use std::path::{Component, Path, PathBuf};

/// A folder a part of the command may run in.
#[derive(Clone, PartialEq)]
pub(super) struct Place {
    /// The `cd` that led here, 0 for the folder the command starts in.
    pub(super) number: usize,
    /// Where it is, when that is sure.
    pub(super) path: Option<PathBuf>,
}

/// A command that may be in more folders than this is asked about.
const PLACES: usize = 32;
/// More moved names than this are not followed.
pub(super) const SPARES: usize = 1_000;

/// The folders `own`, the `cd` with this `number`, may leave the shell in. It
/// is only the new one when every step of the command is `sure` to run and the
/// folder is there. Otherwise the shell may still be where it was. `None` when
/// there are too many to follow.
pub(super) fn after(
    places: &[Place],
    own: &str,
    number: usize,
    moved: &[Spare],
    sure: bool,
) -> Option<Vec<Place>> {
    let words = super::program(own).filter(|(name, _)| name == "cd");
    let target = match words.as_ref().map(|(_, words)| words.as_slice()) {
        Some([word]) if !word.starts_with('-') => Some(word.as_str()),
        _ => None,
    };
    let mut led: Vec<Place> = Vec::new();
    let mut there = true;
    for place in places {
        let path = target.and_then(|target| place.path_of(target));
        let from = path.as_ref().and_then(|path| came_from(path, moved));
        let real = match &from {
            Some(origin) => origin.clone(),
            None => path.clone(),
        };
        // A link leads elsewhere, and a folder that is not there yet may be
        // made as one.
        let folder = real.as_ref().is_some_and(|path| is_folder(path));
        there &= folder && (from.is_some() || !real.is_some_and(|path| left(&path, moved)));
        let place = Place {
            number,
            path: path.filter(|_| folder),
        };
        if !led.contains(&place) {
            led.push(place);
        }
    }
    if !(sure && there && led.len() == 1) {
        for place in places {
            if !led.iter().any(|own| own.path == place.path) {
                led.push(place.clone());
            }
        }
    }
    (led.len() <= PLACES).then_some(led)
}

impl Place {
    /// The path of `name` used here, when both are spelled out. A climb out of
    /// a link does not lead back, so it is not followed.
    fn path_of(&self, name: &str) -> Option<PathBuf> {
        let name = spelled(name)?;
        let mut path = if name.starts_with('/') {
            PathBuf::from("/")
        } else {
            self.path.clone()?
        };
        for part in Path::new(&name).components() {
            match part {
                Component::Normal(part) => path.push(part),
                Component::ParentDir => {
                    if is_link(&path) {
                        return None;
                    }
                    path.pop();
                }
                _ => {}
            }
        }
        // The same file is spelled in one way, whatever links lead to it. The
        // last part stays as it is, because a move takes the link itself.
        let real = path.ancestors().skip(1).find_map(|folder| {
            let rest = path.strip_prefix(folder).ok()?;
            Some(folder.canonicalize().ok()?.join(rest))
        });
        Some(real.unwrap_or(path))
    }
}

fn is_folder(path: &Path) -> bool {
    path.symlink_metadata()
        .is_ok_and(|found| found.file_type().is_dir())
}

fn is_link(path: &Path) -> bool {
    path.symlink_metadata()
        .is_ok_and(|found| found.file_type().is_symlink())
}

fn is_there(path: &Path) -> bool {
    path.symlink_metadata().is_ok()
}

/// `name` without its quotes, when the shell has nothing to work out in it.
fn spelled(name: &str) -> Option<String> {
    if name.is_empty() || name.contains(['$', '`', '*', '?', '[', '{', '~', '(']) {
        return None;
    }
    if !name.contains(['"', '\'', '\\']) {
        return Some(name.to_owned());
    }
    match shell_tokens(name, true).ok()?.as_slice() {
        [name] if !name.is_empty() => Some(name.clone()),
        _ => None,
    }
}

/// What `path` has below `folder`, empty for the folder itself. Two names that
/// differ in case only may be one file.
fn below(path: &Path, folder: &Path) -> Option<PathBuf> {
    let same = |one: Component<'_>, other: Component<'_>| {
        one == other
            || one.as_os_str().to_string_lossy().to_lowercase()
                == other.as_os_str().to_string_lossy().to_lowercase()
    };
    let mut rest = path.components();
    for part in folder.components() {
        if !same(rest.next()?, part) {
            return None;
        }
    }
    Some(rest.as_path().to_path_buf())
}

/// Where what is now at `path` was before the command, when a move put it
/// there. `Some(None)` when that is not known.
fn came_from(path: &Path, moved: &[Spare]) -> Option<Option<PathBuf>> {
    moved.iter().rev().find_map(|spare| spare.exactly(path))
}

/// Whether a move may have taken away what was at `path`.
fn left(path: &Path, moved: &[Spare]) -> bool {
    moved
        .iter()
        .filter_map(|spare| spare.origin.as_ref())
        .any(|origin| below(path, origin).is_some())
}

/// A name an `mv` gave.
#[derive(Clone)]
pub(super) struct Spare {
    name: String,
    /// How many of its last parts tell it apart from other names there.
    last: usize,
    /// The number of the folder the `mv` ran in.
    place: usize,
    /// The path of the name, when that is sure.
    at: Option<PathBuf>,
    /// Where the file was before the command, when that is sure.
    origin: Option<PathBuf>,
}

impl Spare {
    /// Whether `written`, used in the folder `place`, may be this file, or one
    /// that moved along in this folder.
    pub(super) fn is(&self, written: &str, place: &Place) -> bool {
        self.met(written, place).is_some()
    }

    /// The same, with where that file was before the command.
    fn met(&self, written: &str, place: &Place) -> Option<Option<PathBuf>> {
        if let (Some(path), Some(_)) = (place.path_of(written), &self.at) {
            return self.exactly(&path);
        }
        if self.may_be(written, place) {
            return Some(self.origin.clone());
        }
        let path = self.within(written, place)?;
        is_there(&path).then_some(Some(path))
    }

    fn exactly(&self, path: &Path) -> Option<Option<PathBuf>> {
        let rest = below(path, self.at.as_ref()?)?;
        if rest.as_os_str().is_empty() {
            return Some(self.origin.clone());
        }
        let path = self.origin.as_ref()?.join(rest);
        is_there(&path).then_some(Some(path))
    }

    /// Whether two names of which one is not spelled out may be the same.
    fn may_be(&self, written: &str, place: &Place) -> bool {
        let (own, name) = (parts(&self.name), parts(written));
        if own == name {
            return true;
        }
        // From another folder, or past a climb or a full path, only the last
        // part is sure to be spelled the same.
        if place.number != self.place || roams(&self.name) || roams(written) {
            return ending(&own, 1) == ending(&name, 1);
        }
        place.number != 0 && ending(&own, self.last) == ending(&name, self.last)
    }

    /// Where `written` was before this folder, which it may be in, moved.
    fn within(&self, written: &str, place: &Place) -> Option<PathBuf> {
        let (own, name) = (parts(&self.name), parts(written));
        let rest = if place.number == self.place {
            name.strip_prefix(own.as_slice())?
        } else {
            name.as_slice()
        };
        let rest = rest.join("/");
        if roams(&rest) || spelled(&rest).is_none() {
            return None;
        }
        self.origin.as_ref().map(|path| path.join(rest))
    }
}

/// What an `mv` moves, and where to.
struct Move<'a> {
    names: Vec<&'a str>,
    target: &'a str,
    /// Whether it is only two names, without an option.
    bare: bool,
}

fn read_move(words: &[String]) -> Option<Move<'_>> {
    let (mut names, mut folder, mut plain, mut bare) = (Vec::new(), None, false, true);
    let mut words = words.iter().map(String::as_str);
    while let Some(word) = words.next() {
        let own = super::super::paths::unquoted(word);
        if plain || !own.starts_with('-') || own == "-" {
            names.push(word);
            continue;
        }
        bare = false;
        if own == "--" {
            plain = true;
        } else if let Some(long) = own.strip_prefix("--") {
            // A long option may be cut short.
            let (option, path) = long
                .split_once('=')
                .map_or((long, None), |(option, path)| (option, Some(path)));
            if "target-directory".starts_with(option) {
                folder = path.or_else(|| words.next());
            }
        } else if let Some((_, path)) = own.split_once('t') {
            folder = Some(path)
                .filter(|path| !path.is_empty())
                .or_else(|| words.next());
        }
    }
    let target = folder.or_else(|| names.pop())?;
    bare &= names.len() == 1;
    Some(Move {
        names,
        target,
        bare,
    })
}

/// Add the names that `own`, an `mv` of something that is there, gives it:
/// the name written last, and that name with the old one behind it, for a
/// folder. What a folder entered on the way holds is not looked up, and
/// neither is a source the shell has yet to work out. A source that an earlier
/// move put there is moved on with what it holds. It leaves its old name when
/// the later steps run only after this one was done, and `halts` is then the
/// whole command.
pub(super) fn follow(
    own: &str,
    places: &[Place],
    moved: &mut Vec<Spare>,
    sure: bool,
    halts: Option<&str>,
) {
    let Some((_, words)) = super::program(own).filter(|(name, _)| name == "mv") else {
        return;
    };
    let Some(Move {
        names,
        target,
        bare,
    }) = read_move(&words)
    else {
        return;
    };
    let mut added = Vec::new();
    for place in places {
        let single = names.len() == 1;
        for name in &names {
            let source = place.path_of(name);
            // Every file it may have been, as a later move may have gone into
            // the folder that an earlier one put there.
            let mut origins: Vec<Option<PathBuf>> = Vec::new();
            for origin in moved.iter().filter_map(|spare| spare.met(name, place)) {
                if !origins.contains(&origin) {
                    origins.push(origin);
                }
            }
            let there = place.number != 0
                || !origins.is_empty()
                || source.as_ref().is_none_or(|path| is_there(path));
            if !there {
                continue;
            }
            if origins.is_empty() {
                origins.push(source.clone());
            }
            let mut give = |name: String, last, origins: Vec<Option<PathBuf>>| {
                let at = place.path_of(&name);
                // What moved into this folder before goes along.
                for spare in moved.iter() {
                    let rest = source
                        .as_ref()
                        .zip(spare.at.as_ref())
                        .and_then(|(source, at)| below(at, source))
                        .filter(|rest| !rest.as_os_str().is_empty());
                    if let (Some(rest), Some(at)) = (rest, &at) {
                        let path = at.join(rest);
                        added.push(Spare {
                            name: path.to_string_lossy().into_owned(),
                            at: Some(path),
                            ..spare.clone()
                        });
                    }
                }
                added.extend(origins.into_iter().map(|origin| Spare {
                    name: name.clone(),
                    last,
                    place: place.number,
                    at: at.clone(),
                    origin,
                }));
            };
            give(format!("{target}/{}", last_part(name)), 2, origins.clone());
            if single {
                // What goes into a folder that is there keeps its own name in
                // it, unless that folder was moved away before.
                let into = place
                    .path_of(target)
                    .is_some_and(|path| path.is_dir() && !left(&path, moved));
                // The folder itself is then what it was.
                if !(into && sure) {
                    if into {
                        origins = vec![None];
                    }
                    give(target.to_owned(), 1, origins);
                }
            }
        }
    }
    if let ([place], [name], Some(text), true) = (places, names.as_slice(), halts, bare) {
        let (source, new) = (place.path_of(name), place.path_of(target));
        if let (Some(source), Some(new)) = (source, new) {
            // A name used once was not made by an earlier step either.
            let free = !is_there(&new)
                && new.parent().is_some_and(is_folder)
                && text.matches(target).count() == 1
                && below(&new, &source).is_none();
            if free {
                moved.retain(|spare| {
                    spare
                        .at
                        .as_ref()
                        .is_none_or(|at| below(at, &source).is_none())
                });
            }
        }
    }
    moved.append(&mut added);
}

/// Whether a name may leave the folder it is used in.
fn roams(name: &str) -> bool {
    let name = super::super::paths::unquoted(name);
    name.starts_with(['/', '~', '$', '`']) || name.split('/').any(|part| part == "..")
}

fn parts(name: &str) -> Vec<&str> {
    super::super::paths::unquoted(name)
        .split('/')
        .filter(|part| !matches!(*part, "" | "."))
        .collect()
}

fn ending<'a>(parts: &'a [&'a str], last: usize) -> &'a [&'a str] {
    &parts[parts.len().saturating_sub(last)..]
}

fn last_part(name: &str) -> &str {
    let name = super::super::paths::unquoted(name).trim_end_matches('/');
    name.rsplit('/').next().unwrap_or(name)
}
