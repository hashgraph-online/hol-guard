//! What one pass over a command has already read of each repository's
//! configuration. A command is asked about word by word, and each question
//! needs the same aliases and hooks folder. A repository with thousands of
//! branches has a configuration large enough that reading it again for every
//! word outlasts the hook.
//!
//! Nothing is kept once the pass ends: the next one reads the files again.

use super::HooksFolder;
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;

/// An alias's name, in lower case, and its text.
pub(super) type Aliases = Rc<Vec<(String, String)>>;

#[derive(Default)]
struct Memo {
    aliases: Vec<(PathBuf, Aliases)>,
    hooks: Vec<(PathBuf, Option<HooksFolder>)>,
}

thread_local! {
    /// None outside a pass, where every question reads the files.
    static MEMO: RefCell<Option<Memo>> = const { RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    static READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Repositories this thread read, for tests that count them.
#[cfg(test)]
pub(super) fn reads() -> usize {
    READS.with(std::cell::Cell::get)
}

/// One pass, ended when dropped.
pub(in crate::pretool) struct Pass {
    outermost: bool,
}

/// Start a pass. A pass inside another one shares what it has read.
#[must_use]
pub(in crate::pretool) fn begin() -> Pass {
    MEMO.with(|memo| {
        let mut memo = memo.borrow_mut();
        let outermost = memo.is_none();
        if outermost {
            *memo = Some(Memo::default());
        }
        Pass { outermost }
    })
}

impl Drop for Pass {
    fn drop(&mut self) {
        if self.outermost {
            MEMO.with(|memo| *memo.borrow_mut() = None);
        }
    }
}

/// The aliases of `repository`, from `read` the first time.
pub(super) fn aliases(repository: &Path, read: impl FnOnce() -> Vec<(String, String)>) -> Aliases {
    once(repository, |memo| &mut memo.aliases, || Rc::new(read()))
}

/// Where `repository` has Git look for hooks, from `read` the first time.
pub(super) fn hooks(
    repository: &Path,
    read: impl FnOnce() -> Option<HooksFolder>,
) -> Option<HooksFolder> {
    once(repository, |memo| &mut memo.hooks, read)
}

fn once<T: Clone>(
    repository: &Path,
    kept: impl Fn(&mut Memo) -> &mut Vec<(PathBuf, T)>,
    read: impl FnOnce() -> T,
) -> T {
    let known = MEMO.with(|memo| {
        memo.borrow_mut().as_mut().and_then(|memo| {
            kept(memo)
                .iter()
                .find(|(path, _)| path == repository)
                .map(|(_, value)| value.clone())
        })
    });
    if let Some(value) = known {
        return value;
    }
    #[cfg(test)]
    READS.with(|reads| reads.set(reads.get() + 1));
    let value = read();
    MEMO.with(|memo| {
        if let Some(memo) = memo.borrow_mut().as_mut() {
            kept(memo).push((repository.to_path_buf(), value.clone()));
        }
    });
    value
}
