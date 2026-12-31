//! Folders opened by a few helper threads before a walk comes to them.
//!
//! Half of a large search goes to waiting for the system to open folders and
//! list them, and macOS does that faster for a few threads at once. A helper
//! opens a folder and reads its first entries. The walk is told of every
//! folder it named, once each, and does the rest itself.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use crate::{Entry, Folder, Reader};

/// With more of them a walk of 320,000 entries was no faster.
const HELPERS: usize = 3;
/// The most helpers of all walks together. One that a slow disk holds counts
/// until it ends, so walks that gave up on that disk leave no more than these.
const ALL_HELPERS: usize = 2 * HELPERS;
static RUNNING: AtomicUsize = AtomicUsize::new(0);
/// The most folders held open ahead of the walk. A process may have only
/// 256 files open.
const AHEAD: usize = 24;

/// An open folder and its first entries.
pub struct Opened {
    folder: Folder,
    batch: Vec<Entry>,
}

impl Opened {
    /// `None` when `path` cannot be opened or listed.
    pub fn read(reader: &mut Reader, path: &Path) -> Option<Self> {
        let folder = Folder::open(path).ok()?;
        let batch = reader.next_batch(&folder).ok()?;
        Some(Self { folder, batch })
    }

    /// The folder and those entries, unless `path` leads elsewhere by now or
    /// the names in the folder changed since it was opened.
    #[must_use]
    pub fn unchanged_at(self, path: &Path) -> Option<(Folder, Vec<Entry>)> {
        self.folder
            .unchanged_at(path)
            .then_some((self.folder, self.batch))
    }

    #[must_use]
    pub fn into_parts(self) -> (Folder, Vec<Entry>) {
        (self.folder, self.batch)
    }
}

/// One helper of those that may run at a time.
pub(crate) struct Place(&'static AtomicUsize);

impl Place {
    /// `None` when `most` are taken.
    pub(crate) fn take(taken: &'static AtomicUsize, most: usize) -> Option<Self> {
        taken
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                (count < most).then_some(count + 1)
            })
            .ok()
            .map(|_| Self(taken))
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A folder to list, with what the walk wants to remember of it.
type Named<T> = (PathBuf, T);

struct Work<T> {
    pending: Vec<Named<T>>,
    ready: VecDeque<(Named<T>, Option<Opened>)>,
    /// How many folders helpers are opening now.
    busy: usize,
    over: bool,
}

struct Shared<T> {
    work: Mutex<Work<T>>,
    /// A folder is pending, there is room for one more, or it is over.
    wanted: Condvar,
    /// A folder is ready.
    ready: Condvar,
}

impl<T> Shared<T> {
    fn work(&self) -> MutexGuard<'_, Work<T>> {
        self.work.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The folders a walk has yet to list, and the helpers that open them.
pub struct Ahead<T: Send + 'static> {
    shared: Arc<Shared<T>>,
}

impl<T: Send + 'static> Ahead<T> {
    /// If no thread is to be had, or earlier walks still hold every place, no
    /// folder is opened ahead.
    #[must_use]
    pub fn start(pending: Vec<Named<T>>) -> Self {
        let shared = Arc::new(Shared {
            work: Mutex::new(Work {
                pending,
                ready: VecDeque::new(),
                busy: 0,
                over: false,
            }),
            wanted: Condvar::new(),
            ready: Condvar::new(),
        });
        for _ in 0..HELPERS {
            let Some(place) = Place::take(&RUNNING, ALL_HELPERS) else {
                break;
            };
            let shared = Arc::clone(&shared);
            let helper = std::thread::Builder::new().name("guard-folders".into());
            let run = move || {
                let _place = place;
                help(&shared);
            };
            if helper.spawn(run).is_err() {
                break;
            }
        }
        Self { shared }
    }

    /// Counts the helpers that have not ended, once this is dropped.
    #[cfg(test)]
    pub(crate) fn helpers(&self) -> impl Fn() -> usize {
        let shared = Arc::downgrade(&self.shared);
        move || shared.strong_count()
    }

    pub fn push(&self, path: PathBuf, note: T) {
        self.shared.work().pending.push((path, note));
        self.shared.wanted.notify_one();
    }

    /// A folder that is ready, or else the last one named that no helper has
    /// begun. The caller must open a folder that comes without [`Opened`].
    /// `None` once every folder named so far was handed out.
    #[must_use]
    pub fn next_folder(&self) -> Option<(PathBuf, T, Option<Opened>)> {
        let mut work = self.shared.work();
        loop {
            if let Some(((path, note), opened)) = work.ready.pop_front() {
                drop(work);
                self.shared.wanted.notify_one();
                return Some((path, note, opened));
            }
            if let Some((path, note)) = work.pending.pop() {
                return Some((path, note, None));
            }
            if work.busy == 0 {
                return None;
            }
            work = self
                .shared
                .ready
                .wait(work)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// Helpers end by themselves after the folder they are at. The walk does not
/// wait for them: a slow disk may hold one long after a limit was reached.
impl<T: Send + 'static> Drop for Ahead<T> {
    fn drop(&mut self) {
        let mut work = self.shared.work();
        work.over = true;
        let ready = std::mem::take(&mut work.ready);
        drop(work);
        self.shared.wanted.notify_all();
        // A helper that is held must not keep these open as well.
        drop(ready);
    }
}

/// A folder a helper took. It always comes back, even from a helper that
/// fails, so the walk neither misses it nor waits for it in vain.
struct Taken<'a, T> {
    shared: &'a Shared<T>,
    named: Option<Named<T>>,
    opened: Option<Opened>,
}

impl<T> Drop for Taken<'_, T> {
    fn drop(&mut self) {
        let mut work = self.shared.work();
        work.busy -= 1;
        if let Some(named) = self.named.take().filter(|_| !work.over) {
            work.ready.push_back((named, self.opened.take()));
        }
        drop(work);
        self.shared.ready.notify_one();
    }
}

fn help<T>(shared: &Shared<T>) {
    let mut reader = Reader::default();
    while let Some(named) = take(shared) {
        let mut taken = Taken {
            shared,
            named: Some(named),
            opened: None,
        };
        taken.opened = taken
            .named
            .as_ref()
            .and_then(|(path, _)| Opened::read(&mut reader, path));
    }
}

/// The next folder for a helper. `None` when the walk is over.
fn take<T>(shared: &Shared<T>) -> Option<Named<T>> {
    let mut work = shared.work();
    loop {
        if work.over {
            return None;
        }
        if work.ready.len() + work.busy < AHEAD {
            if let Some(named) = work.pending.pop() {
                work.busy += 1;
                return Some(named);
            }
        }
        work = shared
            .wanted
            .wait(work)
            .unwrap_or_else(PoisonError::into_inner);
    }
}
