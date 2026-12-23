//! Where a contained run's output goes while a peeled wrapper shapes it.
//!
//! Guard's own sink redirects its streams around the core of a wrapped call:
//! a trailing `2>&1` sends standard error to standard output, and a filter
//! chain captures standard output (with standard error, when merged) so the
//! chain can run over it once the core ends. Every write this sink makes on
//! a run's behalf goes through here, so the same redirections hold.
//!
//! A terminal gets at most `OUTPUT_LIMIT` bytes of a stream, as display text.
//! A filter chain reads the raw bytes instead, up to `CAPTURE_LIMIT`, so
//! `tail` finds the real end and `grep` sees what the command wrote; only
//! the chain's result is limited and made display text. A stream cut at
//! `CAPTURE_LIMIT` is noted after the chain's result, never inside the
//! chain's input, so no filter can drop the notice.
//!
//! A stream no chain holds reaches the terminal while the run goes on
//! (GSB-T051): its settled lines are written as they appear, and the replay
//! at exit writes only the rest.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// The most of a stream written to the terminal.
const OUTPUT_LIMIT: usize = 1024 * 1024;
/// The most of a stream held for a filter chain to read.
const CAPTURE_LIMIT: usize = 64 * 1024 * 1024;
const TRUNCATED: &str = "\n[HOL Guard truncated restricted pytest output]\n";

/// What [`Shaping::follow`] has written of one stream, as display text, and
/// the stream's length when it last looked.
#[derive(Default)]
pub(super) struct Streamed {
    shown: Vec<u8>,
    length: u64,
}

/// The redirections of the wrapper being run, when one is.
#[derive(Default)]
pub(super) struct Shaping(Mutex<Option<Frame>>);

struct Frame {
    merge: bool,
    captured: Option<Vec<u8>>,
    cut: bool,
}

impl Shaping {
    /// Start shaping: with `merge`, standard error joins standard output;
    /// with `capture`, standard output is held instead of written. `false`
    /// when a wrapper is already being shaped.
    pub(super) fn enter(&self, merge: bool, capture: bool) -> bool {
        let mut frame = self.frame();
        if frame.is_some() {
            return false;
        }
        *frame = Some(Frame {
            merge,
            captured: capture.then(Vec::new),
            cut: false,
        });
        true
    }

    /// Stop shaping: the output held since `enter`, and whether a stream
    /// was cut at `CAPTURE_LIMIT` while held.
    pub(super) fn leave(&self) -> (Vec<u8>, bool) {
        self.frame()
            .take()
            .and_then(|frame| Some((frame.captured?, frame.cut)))
            .unwrap_or_default()
    }

    /// Whether standard error joins standard output.
    pub(super) fn merges(&self) -> bool {
        self.frame().as_ref().is_some_and(|frame| frame.merge)
    }

    /// Replay what [`Self::follow`] has not written of a run's standard
    /// output in `file`. The first `OUTPUT_LIMIT` raw bytes, for the denial
    /// check.
    pub(super) fn replay_out(&self, file: File, streamed: &Streamed) -> Vec<u8> {
        self.replay(file, self.held(false), streamed, |bytes| self.out(bytes))
    }

    /// [`Self::replay_out`] for standard error.
    pub(super) fn replay_err(&self, file: File, streamed: &Streamed) -> Vec<u8> {
        self.replay(file, self.held(true), streamed, |bytes| self.err(bytes))
    }

    /// Write the settled lines of a running stream in `file` that
    /// `streamed` has not written yet. A stream a filter chain holds is
    /// left to the replay.
    #[cfg(unix)]
    pub(super) fn follow(&self, file: &File, error: bool, streamed: &mut Streamed) {
        let length = file.metadata().map_or(0, |metadata| metadata.len());
        if self.held(error) || length == streamed.length || streamed.shown.len() >= OUTPUT_LIMIT {
            return;
        }
        streamed.length = length;
        let Some(new) = settled(&read_now(file), &streamed.shown, secrets::longest()) else {
            return;
        };
        if error {
            self.err(&new);
        } else {
            self.out(&new);
        }
        streamed.shown.extend_from_slice(&new);
    }

    /// Whether a filter chain holds standard output, or standard error.
    fn held(&self, error: bool) -> bool {
        self.captures() && (!error || self.merges())
    }

    /// Write a stream held for a filter chain raw, up to `CAPTURE_LIMIT`,
    /// and the part of any other `streamed` has not written as display text.
    fn replay(&self, file: File, held: bool, streamed: &Streamed, sink: impl Fn(&[u8])) -> Vec<u8> {
        if !held {
            let (raw, truncated) = read(file, OUTPUT_LIMIT);
            let text = shown(&raw, truncated);
            // A run that rewrote what was streamed gets its final text whole.
            sink(
                text.strip_prefix(streamed.shown.as_slice())
                    .unwrap_or(&text),
            );
            return raw;
        }
        let (mut raw, truncated) = read(file, CAPTURE_LIMIT);
        sink(&raw);
        if let Some(frame) = self.frame().as_mut() {
            frame.cut |= truncated;
        }
        raw.truncate(OUTPUT_LIMIT);
        raw
    }

    /// Write a filter chain's result to standard output as display text,
    /// with the truncation notice when it, or the input `cut`, was cut.
    pub(super) fn show(&self, bytes: &[u8], cut: bool) {
        let (bytes, more) = secrets::redacted_prefix(bytes, OUTPUT_LIMIT);
        self.out(&shown(&bytes, cut || more));
    }

    /// Write held output to standard error as display text, cut at
    /// `OUTPUT_LIMIT` with the truncation notice, the way [`Self::show`]
    /// writes a filter chain's result. A scratch log that cannot be written
    /// sends its output here, so the terminal never takes the raw capture.
    pub(super) fn show_err(&self, bytes: &[u8], cut: bool) {
        let (bytes, more) = secrets::redacted_prefix(bytes, OUTPUT_LIMIT);
        self.err(&shown(&bytes, cut || more));
    }

    /// Write `bytes` to standard output.
    pub(super) fn out(&self, bytes: &[u8]) {
        match self.frame().as_mut() {
            Some(Frame {
                captured: Some(captured),
                ..
            }) => captured.extend_from_slice(bytes),
            _ => write(&mut std::io::stdout().lock(), bytes),
        }
    }

    /// Write `bytes` to standard error.
    pub(super) fn err(&self, bytes: &[u8]) {
        match self.frame().as_mut() {
            Some(Frame {
                merge: true,
                captured: Some(captured),
                ..
            }) => captured.extend_from_slice(bytes),
            Some(Frame { merge: true, .. }) => write(&mut std::io::stdout().lock(), bytes),
            _ => write(&mut std::io::stderr().lock(), bytes),
        }
    }

    fn captures(&self) -> bool {
        self.frame()
            .as_ref()
            .is_some_and(|frame| frame.captured.is_some())
    }

    fn frame(&self) -> MutexGuard<'_, Option<Frame>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Open the scratch log a peeled `> FILE` names, before the core runs, as
/// the shell opens a redirect first. The file is never followed through a
/// link, and only a regular file of this user's with a single link is
/// emptied and written, so a name planted in a shared temporary directory
/// cannot carry the write to another file.
#[cfg(unix)]
pub(super) fn open_log(path: &std::path::Path) -> Option<File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let metadata = file.metadata().ok()?;
    let owned = metadata.file_type().is_file()
        && metadata.uid() == nix::unistd::geteuid().as_raw()
        && metadata.nlink() == 1;
    (owned && file.set_len(0).is_ok()).then_some(file)
}

#[cfg(not(unix))]
pub(super) fn open_log(_path: &std::path::Path) -> Option<File> {
    None
}

/// Write the output held for a scratch log to it, raw, with the truncation
/// notice when a stream was cut at `CAPTURE_LIMIT`. A failed write, such as a
/// full disk, is returned so the caller can keep the output and the status
/// honest rather than report a log that was only partly saved.
pub(super) fn write_log(mut file: File, captured: &[u8], cut: bool) -> std::io::Result<()> {
    file.write_all(captured)?;
    if cut {
        file.write_all(TRUNCATED.as_bytes())?;
    }
    file.flush()
}

fn write(stream: &mut impl Write, bytes: &[u8]) {
    if !bytes.is_empty() {
        let _ = stream.write_all(bytes);
    }
    let _ = stream.flush();
}

/// Up to `limit` bytes of `file`, and whether it held more. A leased
/// workspace value is redacted in the file's own coordinates, reading the
/// longest form of one value past the limit, so a value across the limit is never shown
/// in part and a file longer than the limit is always marked as cut.
fn read(mut file: File, limit: usize) -> (Vec<u8>, bool) {
    let mut raw = Vec::new();
    if file.seek(SeekFrom::Start(0)).is_ok() {
        let bound = u64::try_from(limit.saturating_add(secrets::MAX_VALUE_BYTES.saturating_mul(2)))
            .unwrap_or(u64::MAX);
        let _ = (&mut file)
            .take(bound.saturating_add(1))
            .read_to_end(&mut raw);
    }
    secrets::redacted_prefix(&raw, limit)
}

/// The stream so far, up to what [`settled`] can need.
#[cfg(unix)]
fn read_now(file: &File) -> Vec<u8> {
    use std::os::unix::fs::FileExt;
    // `read_at` leaves the offset the run writes at where it is.
    let mut raw = vec![0; OUTPUT_LIMIT + secrets::MAX_VALUE_BYTES * 2];
    let mut filled = 0;
    while filled < raw.len() {
        match file.read_at(&mut raw[filled..], filled as u64) {
            Ok(0) | Err(_) => break,
            Ok(read) => filled += read,
        }
    }
    raw.truncate(filled);
    raw
}

/// The display text of `raw`, a running stream, past `shown` and up to its
/// last settled line, or `None` with nothing new.
///
/// The stream is redacted from its start each time, raw and as display text,
/// twice: whole, and cut short by `longest`, the longest leased value in any
/// registered form, counted in raw bytes. Only the text both agree on is
/// shown. A value still being written starts after the cut, so neither text
/// shows it before the cut; a complete value that straddles the cut is
/// replaced in the whole text and not in the cut one, so the two part before
/// it. A redaction marker never stretches the holdback, and a value whose
/// line endings match no registered raw form is still matched whole.
fn settled(raw: &[u8], shown_so_far: &[u8], longest: usize) -> Option<Vec<u8>> {
    let whole = shown(&secrets::redacted_prefix(raw, OUTPUT_LIMIT).0, false);
    let cut = raw.len().saturating_sub(longest).min(OUTPUT_LIMIT);
    let held = shown(&secrets::redacted_prefix(raw, cut).0, false);
    let agreed = whole
        .iter()
        .zip(&held)
        .take_while(|(left, right)| left == right)
        .count();
    let end = whole[..agreed]
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |index| index + 1);
    let new = whole
        .strip_prefix(shown_so_far)?
        .get(..end.checked_sub(shown_so_far.len())?)?;
    (!new.is_empty()).then(|| new.to_vec())
}

/// How often a running stream is checked for new settled lines.
#[cfg(unix)]
const FOLLOW_EVERY: std::time::Duration = std::time::Duration::from_millis(200);

/// Run `run`, writing the settled output it leaves in `stdout` and `stderr`
/// as it goes, and what was written of each.
#[cfg(unix)]
pub(super) fn streaming<T>(
    output: &Shaping,
    stdout: &File,
    stderr: &File,
    run: impl FnOnce() -> T,
) -> (T, (Streamed, Streamed)) {
    use std::sync::mpsc::{channel, RecvTimeoutError};
    std::thread::scope(|scope| {
        let (stop, stopped) = channel::<()>();
        let follower = scope.spawn(move || {
            let mut streamed = (Streamed::default(), Streamed::default());
            while let Err(RecvTimeoutError::Timeout) = stopped.recv_timeout(FOLLOW_EVERY) {
                output.follow(stdout, false, &mut streamed.0);
                output.follow(stderr, true, &mut streamed.1);
            }
            streamed
        });
        let ran = run();
        drop(stop);
        (ran, follower.join().unwrap_or_default())
    })
}

fn shown(raw: &[u8], truncated: bool) -> Vec<u8> {
    let mut text = secrets::redacted_text(display_text(raw), display_text);
    if truncated {
        text.push_str(TRUNCATED);
    }
    text.into_bytes()
}

use super::secrets;
use crate::restricted_backend::display_text;

#[cfg(test)]
#[path = "contained_workspace_sink_output_tests.rs"]
mod tests;
