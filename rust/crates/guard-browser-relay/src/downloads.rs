//! Holds the downloads of a browser Guard started until each is decided (BPN-T062).
//!
//! Chrome saves a download wherever the last connection that called `setDownloadBehavior` asked.
//! Guard's own connection asks first, for a holding folder inside the browser's throwaway
//! profile, and every later request from the driver is rewritten to the same folder. The relay
//! remembers the folder the driver wanted. When a download completes, the browser's "completed"
//! event is kept back from the driver while the file is read and decided on its own thread, so
//! the page gate and the driver's other traffic keep flowing. An allowed file is moved to the
//! driver's folder and the event is forwarded. A refused file, or one whose content contradicts
//! its name, is deleted and the driver is told the download was cancelled.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::caps::{DOWNLOADS_AWAITING_DECISION, TRACKED_TARGETS};
use crate::command::{Command, RelayDecision};
use crate::file_kind::{classify, FileKind, HEAD_BYTES, TAIL_BYTES};
use crate::serve::DeciderFactory;
use crate::targets::origin;

/// The command that chooses where downloads go.
pub const DOWNLOAD_BEHAVIOR: &str = "Browser.setDownloadBehavior";
/// Its older per-page form, which a driver may still send.
const PAGE_DOWNLOAD_BEHAVIOR: &str = "Page.setDownloadBehavior";

/// One completed download, read from the holding folder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Download {
    /// The address the file came from.
    pub url: String,
    /// The name the site suggested.
    pub name: String,
    /// The site the file came from.
    pub site: Option<String>,
    /// What the file is, by its content.
    pub kind: FileKind,
    /// The content contradicts the name. Such a file is never handed over.
    pub mismatch: bool,
    pub size: u64,
    /// Lowercase hex SHA-256 of the content.
    pub sha256: String,
}

/// A folder the driver asked downloads to go to.
#[derive(Clone, Debug)]
struct Folder {
    path: PathBuf,
    /// `allowAndName`: the file is named by its id, not by the name the site suggested.
    named: bool,
}

#[derive(Default)]
struct Begun {
    url: String,
    name: String,
    frame: Option<String>,
}

#[derive(Default)]
struct State {
    /// By browser context; `None` is the default context.
    folders: HashMap<Option<String>, Folder>,
    /// The context of each page, by target id (the id of its main frame).
    contexts: HashMap<String, String>,
    begun: HashMap<String, Begun>,
}

/// What the browser side does with one event.
pub(crate) enum Seen {
    Pass,
    /// A finished download: settle it, then send what [`Downloads::settle`] returns.
    Completed(Value),
}

pub(crate) struct Downloads {
    holding: PathBuf,
    state: Mutex<State>,
    deciding: AtomicUsize,
    decider: Arc<DeciderFactory>,
}

impl Downloads {
    pub(crate) fn new(holding: PathBuf, decider: Arc<DeciderFactory>) -> Self {
        Self {
            holding,
            state: Mutex::default(),
            deciding: AtomicUsize::new(0),
            decider,
        }
    }

    /// The parameters that send every download of `context` to the holding folder.
    pub(crate) fn behavior(&self, context: Option<&str>) -> Value {
        let mut params = json!({
            "behavior": "allowAndName",
            "downloadPath": self.holding.to_string_lossy(),
            "eventsEnabled": true,
        });
        if let Some(context) = context {
            params["browserContextId"] = json!(context);
        }
        params
    }

    /// The text to send instead of the driver's `command`, when it chooses where downloads go.
    /// A driver that refuses downloads is forwarded unchanged.
    pub(crate) fn rewrite(&self, command: &Command) -> Option<String> {
        if command.method != DOWNLOAD_BEHAVIOR && command.method != PAGE_DOWNLOAD_BEHAVIOR {
            return None;
        }
        let param = |key: &str| command.params.get(key).and_then(Value::as_str);
        let context = param("browserContextId").map(str::to_owned);
        let behavior = param("behavior").unwrap_or_default();
        if behavior == "deny" {
            lock(&self.state).folders.remove(&context);
            return None;
        }
        let wanted = param("downloadPath").filter(|path| !path.is_empty());
        let mut state = lock(&self.state);
        match (behavior, wanted) {
            ("allow" | "allowAndName", Some(path)) if state.folders.len() < TRACKED_TARGETS => {
                let folder = Folder {
                    path: PathBuf::from(path),
                    named: behavior == "allowAndName",
                };
                state.folders.insert(context.clone(), folder);
            }
            _ => {
                state.folders.remove(&context);
            }
        }
        drop(state);
        let mut text = json!({
            "id": command.id,
            "method": DOWNLOAD_BEHAVIOR,
            "params": self.behavior(context.as_deref()),
        });
        if let Some(session) = &command.session_id {
            text["sessionId"] = json!(session);
        }
        Some(text.to_string())
    }

    /// Notes what downloads need from one browser message.
    pub(crate) fn observe(&self, text: &str) -> Seen {
        if !text.contains("\"Browser.download") && !text.contains("\"Target.") {
            return Seen::Pass;
        }
        let Ok(message) = serde_json::from_str::<Value>(text) else {
            return Seen::Pass;
        };
        let params = message.get("params").unwrap_or(&Value::Null);
        let field = |pointer: &str| params.pointer(pointer).and_then(Value::as_str);
        let mut state = lock(&self.state);
        match message.get("method").and_then(Value::as_str) {
            Some(
                "Target.attachedToTarget" | "Target.targetCreated" | "Target.targetInfoChanged",
            ) => {
                if let (Some(target), Some(context)) = (
                    field("/targetInfo/targetId"),
                    field("/targetInfo/browserContextId"),
                ) {
                    if state.contexts.len() < TRACKED_TARGETS {
                        state.contexts.insert(target.to_owned(), context.to_owned());
                    }
                }
                Seen::Pass
            }
            Some("Browser.downloadWillBegin") => {
                if let Some(guid) = field("/guid") {
                    if state.begun.len() < TRACKED_TARGETS {
                        let begun = Begun {
                            url: field("/url").unwrap_or_default().to_owned(),
                            name: field("/suggestedFilename").unwrap_or_default().to_owned(),
                            frame: field("/frameId").map(str::to_owned),
                        };
                        state.begun.insert(guid.to_owned(), begun);
                    }
                }
                Seen::Pass
            }
            Some("Browser.downloadProgress") => match field("/state") {
                Some("completed") => Seen::Completed(message),
                Some("canceled") => {
                    if let Some(guid) = field("/guid") {
                        state.begun.remove(guid);
                    }
                    Seen::Pass
                }
                _ => Seen::Pass,
            },
            _ => Seen::Pass,
        }
    }

    /// Settles a completed download on its own thread and passes the event to send to `send`.
    /// Past the cap, the download is refused at once.
    pub(crate) fn hand_over(
        self: &Arc<Self>,
        event: Value,
        send: impl FnOnce(String) + Send + 'static,
    ) {
        if self.deciding.fetch_add(1, Ordering::SeqCst) >= DOWNLOADS_AWAITING_DECISION {
            self.deciding.fetch_sub(1, Ordering::SeqCst);
            return send(self.refuse(event));
        }
        let downloads = Arc::clone(self);
        let spawned = std::thread::Builder::new()
            .name("guard-browser-download".to_owned())
            .spawn(move || {
                let text = downloads.settle(event);
                downloads.deciding.fetch_sub(1, Ordering::SeqCst);
                send(text);
            });
        if spawned.is_err() {
            self.deciding.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// Decides one completed download and returns the event the driver gets.
    pub(crate) fn settle(&self, event: Value) -> String {
        let Some(guid) = event
            .pointer("/params/guid")
            .and_then(Value::as_str)
            .filter(|guid| safe_id(guid))
            .map(str::to_owned)
        else {
            return refused(event);
        };
        let begun = lock(&self.state).begun.remove(&guid).unwrap_or_default();
        let held = self.holding.join(&guid);
        let Ok(download) = read(&held, &begun) else {
            return self.refuse(event);
        };
        let mut decider = (self.decider)();
        if download.mismatch || decider.download(&download) != RelayDecision::Forward {
            return self.refuse(event);
        }
        let Some(folder) = self.folder(begun.frame.as_deref()) else {
            // The driver asked for no folder: the file stays held, where it was saved.
            decider.downloaded(&download, &held);
            return event.to_string();
        };
        let name = if folder.named {
            guid.clone()
        } else {
            file_name(&download.name, &guid)
        };
        let target = folder.path.join(name);
        match move_new(&held, &target) {
            Ok(()) => {
                decider.downloaded(&download, &target);
                event.to_string()
            }
            Err(_) => self.refuse(event),
        }
    }

    fn folder(&self, frame: Option<&str>) -> Option<Folder> {
        let state = lock(&self.state);
        let context = frame.and_then(|frame| state.contexts.get(frame)).cloned();
        if let Some(folder) = state.folders.get(&context) {
            return Some(folder.clone());
        }
        if let Some(folder) = state.folders.get(&None) {
            return Some(folder.clone());
        }
        let mut all = state.folders.values();
        match (all.next(), all.next()) {
            (Some(only), None) => Some(only.clone()),
            _ => None,
        }
    }

    fn refuse(&self, event: Value) -> String {
        if let Some(guid) = event.pointer("/params/guid").and_then(Value::as_str) {
            if safe_id(guid) {
                let _ = fs::remove_file(self.holding.join(guid));
            }
        }
        refused(event)
    }
}

/// The event with its state changed to cancelled.
fn refused(mut event: Value) -> String {
    if let Some(params) = event.get_mut("params").and_then(Value::as_object_mut) {
        params.insert("state".to_owned(), json!("canceled"));
    }
    event.to_string()
}

/// Chrome names held files by a GUID. Anything else could leave the folder.
fn safe_id(guid: &str) -> bool {
    !guid.is_empty()
        && guid.len() <= 64
        && guid
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// The suggested name with any folder part dropped, or the id when nothing usable is left.
fn file_name(suggested: &str, guid: &str) -> String {
    let last = suggested.rsplit(['/', '\\']).next().unwrap_or_default();
    if last.is_empty() || last == "." || last == ".." || last.len() > 255 {
        return guid.to_owned();
    }
    last.to_owned()
}

fn read(path: &Path, begun: &Begun) -> io::Result<Download> {
    let mut file = File::open(path)?;
    let size = file.metadata()?.len();
    let mut hasher = Sha256::new();
    let mut head = Vec::with_capacity(HEAD_BYTES);
    let mut chunk = vec![0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        if head.len() < HEAD_BYTES {
            let take = (HEAD_BYTES - head.len()).min(read);
            head.extend_from_slice(&chunk[..take]);
        }
        hasher.update(&chunk[..read]);
    }
    let mut tail = Vec::new();
    if size >= TAIL_BYTES as u64 {
        file.seek(SeekFrom::End(-(TAIL_BYTES as i64)))?;
        tail.resize(TAIL_BYTES, 0);
        file.read_exact(&mut tail)?;
    }
    let (kind, mismatch) = classify(&begun.name, &head, &tail);
    let sha256 = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok(Download {
        url: begun.url.clone(),
        name: begun.name.clone(),
        site: origin(&begun.url),
        kind,
        mismatch,
        size,
        sha256,
    })
}

/// Moves `from` to `to`, never replacing a file that is already there.
fn move_new(from: &Path, to: &Path) -> io::Result<()> {
    if fs::symlink_metadata(to).is_ok() {
        return Err(io::Error::from(io::ErrorKind::AlreadyExists));
    }
    if fs::hard_link(from, to).is_ok() {
        return fs::remove_file(from);
    }
    let mut source = File::open(from)?;
    let mut target = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(to)?;
    let copied = io::copy(&mut source, &mut target)
        .and_then(|_| target.sync_all())
        .and_then(|()| crate::download_mark::carry(from, to));
    if let Err(error) = copied {
        // A half-written copy, or one without its mark, never reaches the driver.
        let _ = fs::remove_file(to);
        return Err(error);
    }
    fs::remove_file(from)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}
