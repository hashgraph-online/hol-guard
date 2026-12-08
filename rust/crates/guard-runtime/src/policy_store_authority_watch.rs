//! OS event-driven watcher for policy authority files.
//!
//! Replaces the previous 5 ms busy-poll loop across three threads per resident
//! (600 full file opens + reads + SHA-256 hashes per second while idle) with a
//! safe kernel file watcher (`kqueue` `EVFILT_VNODE` on macOS, `inotify` on
//! Linux) backed by a periodic defense-in-depth fallback sweep.

use std::path::Path;
use std::time::Duration;

#[cfg(any(target_os = "macos", target_os = "linux"))]
const KERNEL_WATCH_FALLBACK: Duration = Duration::from_millis(500);
const POLL_FALLBACK_INTERVAL: Duration = Duration::from_millis(100);

#[cfg(target_os = "macos")]
mod platform {
    use super::{KERNEL_WATCH_FALLBACK, POLL_FALLBACK_INTERVAL};
    use nix::errno::Errno;
    use nix::fcntl::{open, OFlag};
    use nix::sys::event::{EvFlags, EventFilter, FilterFlag, KEvent, Kqueue};
    use nix::sys::stat::{fstat, Mode};
    use std::fs;
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    use std::thread;

    pub(super) struct AuthorityWatcher {
        kq: Option<Kqueue>,
        file_fd: Option<OwnedFd>,
        file_id: Option<(u64, u64)>,
        dir_fd: Option<OwnedFd>,
        dir_id: Option<(u64, u64)>,
    }

    impl AuthorityWatcher {
        pub(super) fn new(path: &Path) -> Self {
            let mut watcher = Self {
                kq: Kqueue::new().ok(),
                file_fd: None,
                file_id: None,
                dir_fd: None,
                dir_id: None,
            };
            watcher.arm(path);
            watcher
        }

        pub(super) fn arm(&mut self, path: &Path) {
            if self.kq.is_none() {
                return;
            }
            let file_meta = fs::symlink_metadata(path)
                .ok()
                .filter(|meta| !meta.file_type().is_symlink() && meta.is_file());
            if let Some(meta) = file_meta {
                self.close_dir();
                let id = (meta.dev(), meta.ino());
                if self.file_id != Some(id) || self.file_fd.is_none() {
                    self.close_file();
                    if let Some(fd) = open_evtonly(path, true) {
                        if let Some(opened_id) = fd_identity(&fd) {
                            if let Some(kq) = self.kq.as_ref() {
                                if register_vnode(kq, &fd, file_fflags()) {
                                    self.file_fd = Some(fd);
                                    self.file_id = Some(opened_id);
                                }
                            }
                        }
                    }
                }
            } else {
                self.close_file();
                let Some(parent) = path.parent() else {
                    self.close_dir();
                    return;
                };
                let dir_meta = fs::metadata(parent).ok().filter(|meta| meta.is_dir());
                if let Some(meta) = dir_meta {
                    let id = (meta.dev(), meta.ino());
                    if self.dir_id != Some(id) || self.dir_fd.is_none() {
                        self.close_dir();
                        if let Some(fd) = open_evtonly(parent, false) {
                            if let Some(opened_id) = fd_identity(&fd) {
                                if let Some(kq) = self.kq.as_ref() {
                                    if register_vnode(kq, &fd, dir_fflags()) {
                                        self.dir_fd = Some(fd);
                                        self.dir_id = Some(opened_id);
                                    }
                                }
                            }
                        }
                    }
                } else {
                    self.close_dir();
                }
            }
        }

        pub(super) fn wait(&mut self) {
            let Some(kq) = self.kq.as_ref() else {
                thread::sleep(POLL_FALLBACK_INTERVAL);
                return;
            };
            if self.file_fd.is_none() && self.dir_fd.is_none() {
                thread::sleep(POLL_FALLBACK_INTERVAL);
                return;
            }
            let timeout = libc::timespec {
                tv_sec: KERNEL_WATCH_FALLBACK.as_secs() as libc::time_t,
                tv_nsec: KERNEL_WATCH_FALLBACK.subsec_nanos() as libc::c_long,
            };
            let mut events = [empty_kevent()];
            match kq.kevent(&[], &mut events, Some(timeout)) {
                Ok(ready) if ready > 0 => {
                    let event = events[0];
                    let invalidated = event.fflags().intersects(
                        FilterFlag::NOTE_DELETE | FilterFlag::NOTE_RENAME | FilterFlag::NOTE_REVOKE,
                    );
                    if invalidated {
                        let ident = event.ident();
                        if self
                            .file_fd
                            .as_ref()
                            .is_some_and(|fd| fd.as_raw_fd() as usize == ident)
                        {
                            self.close_file();
                        } else if self
                            .dir_fd
                            .as_ref()
                            .is_some_and(|fd| fd.as_raw_fd() as usize == ident)
                        {
                            self.close_dir();
                        }
                    }
                }
                Ok(_) => {}
                Err(Errno::EINTR) => {}
                Err(_) => thread::sleep(POLL_FALLBACK_INTERVAL),
            }
        }

        fn close_file(&mut self) {
            self.file_fd = None;
            self.file_id = None;
        }

        fn close_dir(&mut self) {
            self.dir_fd = None;
            self.dir_id = None;
        }
    }

    fn fd_identity(fd: &OwnedFd) -> Option<(u64, u64)> {
        let stat = fstat(fd).ok()?;
        Some((stat.st_dev as u64, stat.st_ino))
    }

    fn file_fflags() -> FilterFlag {
        FilterFlag::NOTE_WRITE
            | FilterFlag::NOTE_DELETE
            | FilterFlag::NOTE_EXTEND
            | FilterFlag::NOTE_ATTRIB
            | FilterFlag::NOTE_LINK
            | FilterFlag::NOTE_RENAME
            | FilterFlag::NOTE_REVOKE
    }

    fn dir_fflags() -> FilterFlag {
        FilterFlag::NOTE_WRITE | FilterFlag::NOTE_DELETE | FilterFlag::NOTE_RENAME
    }

    fn open_evtonly(path: &Path, nofollow: bool) -> Option<OwnedFd> {
        let mut flags = OFlag::from_bits_retain(libc::O_EVTONLY) | OFlag::O_CLOEXEC;
        if nofollow {
            flags |= OFlag::O_NOFOLLOW;
        }
        open(path, flags, Mode::empty()).ok()
    }

    fn empty_kevent() -> KEvent {
        KEvent::new(
            0,
            EventFilter::EVFILT_VNODE,
            EvFlags::empty(),
            FilterFlag::empty(),
            0,
            0,
        )
    }

    fn register_vnode(kq: &Kqueue, fd: &OwnedFd, fflags: FilterFlag) -> bool {
        let change = KEvent::new(
            fd.as_raw_fd() as usize,
            EventFilter::EVFILT_VNODE,
            EvFlags::EV_ADD | EvFlags::EV_ENABLE | EvFlags::EV_CLEAR,
            fflags,
            0,
            0,
        );
        kq.kevent(&[change], &mut [], None).is_ok()
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::{KERNEL_WATCH_FALLBACK, POLL_FALLBACK_INTERVAL};
    use nix::errno::Errno;
    use nix::poll::{poll, PollFd, PollFlags, PollTimeout};
    use nix::sys::inotify::{AddWatchFlags, InitFlags, Inotify, WatchDescriptor};
    use std::ffi::OsString;
    use std::os::fd::AsFd;
    use std::path::Path;
    use std::thread;
    use std::time::Instant;

    const MAX_DRAIN_READS: usize = 8;

    pub(super) struct AuthorityWatcher {
        inotify: Option<Inotify>,
        wd: Option<WatchDescriptor>,
        target_name: Option<OsString>,
    }

    impl AuthorityWatcher {
        pub(super) fn new(path: &Path) -> Self {
            let mut watcher = Self {
                inotify: Inotify::init(InitFlags::IN_CLOEXEC | InitFlags::IN_NONBLOCK).ok(),
                wd: None,
                target_name: path.file_name().map(OsString::from),
            };
            watcher.arm(path);
            watcher
        }

        pub(super) fn arm(&mut self, path: &Path) {
            if self.inotify.is_none() {
                self.inotify = Inotify::init(InitFlags::IN_CLOEXEC | InitFlags::IN_NONBLOCK).ok();
                self.wd = None;
            }
            if self.inotify.is_none() {
                return;
            }
            self.ensure_parent_watch(path);
            // Drain events predating the upcoming sample so only changes
            // arriving during or after the sample wake `wait()`.
            if self.wd.is_some() {
                let _ = self.drain_matching(false);
                // If draining saw an invalidation or overflow, re-register
                // the current parent before sampling so subsequent writes wake.
                if self.inotify.is_none() {
                    self.inotify =
                        Inotify::init(InitFlags::IN_CLOEXEC | InitFlags::IN_NONBLOCK).ok();
                }
                self.ensure_parent_watch(path);
            }
        }

        fn ensure_parent_watch(&mut self, path: &Path) {
            let Some(inotify) = self.inotify.as_ref() else {
                return;
            };
            if self.wd.is_some() {
                return;
            }
            if let Some(parent) = path.parent() {
                let mask = AddWatchFlags::IN_MODIFY
                    | AddWatchFlags::IN_CLOSE_WRITE
                    | AddWatchFlags::IN_MOVED_TO
                    | AddWatchFlags::IN_MOVED_FROM
                    | AddWatchFlags::IN_CREATE
                    | AddWatchFlags::IN_DELETE
                    | AddWatchFlags::IN_ATTRIB
                    | AddWatchFlags::IN_DELETE_SELF
                    | AddWatchFlags::IN_MOVE_SELF;
                if let Ok(wd) = inotify.add_watch(parent, mask) {
                    self.wd = Some(wd);
                }
            }
        }

        pub(super) fn wait(&mut self) {
            if self.inotify.is_none() || self.wd.is_none() {
                thread::sleep(POLL_FALLBACK_INTERVAL);
                return;
            }
            let deadline = Instant::now() + KERNEL_WATCH_FALLBACK;
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return;
                }
                let timeout_ms = u16::try_from(remaining.as_millis().max(1)).unwrap_or(u16::MAX);
                let poll_result = {
                    let Some(inotify) = self.inotify.as_ref() else {
                        return;
                    };
                    let mut pfds = [PollFd::new(inotify.as_fd(), PollFlags::POLLIN)];
                    poll(&mut pfds, PollTimeout::from(timeout_ms))
                };
                match poll_result {
                    Ok(0) => return,
                    Ok(_) => {
                        if self.drain_matching(true) {
                            return;
                        }
                    }
                    Err(Errno::EINTR) => continue,
                    Err(_) => {
                        thread::sleep(POLL_FALLBACK_INTERVAL);
                        return;
                    }
                }
            }
        }

        fn drain_matching(&mut self, stop_on_match: bool) -> bool {
            let mut matched = false;
            let mut reset_watch = false;
            let mut rebuild_instance = false;
            for _ in 0..MAX_DRAIN_READS {
                let Some(inotify) = self.inotify.as_ref() else {
                    break;
                };
                let Ok(events) = inotify.read_events() else {
                    break;
                };
                if events.is_empty() {
                    break;
                }
                for event in events {
                    if event.mask.contains(AddWatchFlags::IN_Q_OVERFLOW) {
                        rebuild_instance = true;
                        matched = true;
                    } else if event.mask.intersects(
                        AddWatchFlags::IN_DELETE_SELF
                            | AddWatchFlags::IN_MOVE_SELF
                            | AddWatchFlags::IN_IGNORED,
                    ) {
                        if self.wd == Some(event.wd) {
                            reset_watch = true;
                            matched = true;
                        }
                    } else if self.wd == Some(event.wd) {
                        if let Some(target) = self.target_name.as_ref() {
                            if event.name.as_deref() == Some(target.as_os_str()) {
                                matched = true;
                            }
                        } else {
                            matched = true;
                        }
                    }
                }
                if rebuild_instance || reset_watch || (stop_on_match && matched) {
                    break;
                }
            }
            if rebuild_instance {
                self.wd = None;
                self.inotify = None;
            } else if reset_watch {
                if let (Some(inotify), Some(wd)) = (self.inotify.as_ref(), self.wd.take()) {
                    let _ = inotify.rm_watch(wd);
                }
            }
            matched
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod platform {
    use super::POLL_FALLBACK_INTERVAL;
    use std::path::Path;
    use std::thread;

    pub(super) struct AuthorityWatcher;

    impl AuthorityWatcher {
        pub(super) fn new(_path: &Path) -> Self {
            Self
        }

        pub(super) fn arm(&mut self, _path: &Path) {}

        pub(super) fn wait(&mut self) {
            thread::sleep(POLL_FALLBACK_INTERVAL);
        }
    }
}

pub(super) struct AuthorityWatcher(platform::AuthorityWatcher);

impl AuthorityWatcher {
    pub(super) fn new(path: &Path) -> Self {
        Self(platform::AuthorityWatcher::new(path))
    }

    pub(super) fn arm(&mut self, path: &Path) {
        self.0.arm(path);
    }

    pub(super) fn wait(&mut self) {
        self.0.wait();
    }
}
