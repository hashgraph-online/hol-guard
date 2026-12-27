use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

use crate::command::{parse_command, CommandFacts, RelayDecider, RelayDecision};
use crate::downloads::{Download, Downloads, Seen};
use crate::file_kind::FileKind;
use crate::serve::DeciderFactory;

const GUID: &str = "5a1b2c3d-0000-4000-8000-00000000000a";
const PAGE: &str = "F00DF00DF00DF00DF00DF00DF00DF00D";
const FILES_SITE: &str = "https://files.example.test";

/// A folder of its own under the system temporary folder, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("guard-relay-downloads-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(path.join("held")).unwrap();
        fs::create_dir_all(path.join("driver")).unwrap();
        Self(path)
    }

    fn held(&self) -> PathBuf {
        self.0.join("held")
    }

    fn driver(&self) -> PathBuf {
        self.0.join("driver")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Answers every download the same way and keeps what it was asked and told.
struct Answer {
    answer: RelayDecision,
    asked: Arc<Mutex<Vec<Download>>>,
    placed: Arc<Mutex<Vec<PathBuf>>>,
}

impl RelayDecider for Answer {
    fn decide(&mut self, _: &CommandFacts) -> RelayDecision {
        RelayDecision::Forward
    }

    fn download(&mut self, download: &Download) -> RelayDecision {
        self.asked.lock().unwrap().push(download.clone());
        self.answer.clone()
    }

    fn downloaded(&mut self, _: &Download, path: &Path) {
        self.placed.lock().unwrap().push(path.to_owned());
    }
}

struct Lab {
    scratch: Scratch,
    downloads: Arc<Downloads>,
    asked: Arc<Mutex<Vec<Download>>>,
    placed: Arc<Mutex<Vec<PathBuf>>>,
}

fn lab(answer: RelayDecision) -> Lab {
    let scratch = Scratch::new();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let placed = Arc::new(Mutex::new(Vec::new()));
    let (seen, put) = (asked.clone(), placed.clone());
    let factory: Arc<DeciderFactory> = Arc::new(move || {
        Box::new(Answer {
            answer: answer.clone(),
            asked: seen.clone(),
            placed: put.clone(),
        })
    });
    let downloads = Arc::new(Downloads::new(scratch.held(), factory));
    Lab {
        scratch,
        downloads,
        asked,
        placed,
    }
}

impl Lab {
    fn driver_asks(&self, behavior: &str) {
        let command = json!({"id": 7, "method": "Browser.setDownloadBehavior", "params": {
            "behavior": behavior,
            "downloadPath": self.scratch.driver().to_string_lossy(),
            "browserContextId": "CTX1",
        }});
        let command = parse_command(&command.to_string()).unwrap();
        assert!(self.downloads.rewrite(&command).is_some());
        let attached = json!({"method": "Target.attachedToTarget", "params": {
            "sessionId": "S1",
            "targetInfo": {"targetId": PAGE, "browserContextId": "CTX1", "type": "page"},
        }});
        assert!(matches!(
            self.downloads.observe(&attached.to_string()),
            Seen::Pass
        ));
    }

    /// The site sends `name` with `content`, and the browser reports it complete.
    fn finish(&self, name: &str, content: &[u8]) -> Value {
        self.finish_in(PAGE, name, content)
    }

    /// [`Lab::finish`] for a download that frame `frame` started.
    fn finish_in(&self, frame: &str, name: &str, content: &[u8]) -> Value {
        let event = self.complete(frame, name, content);
        serde_json::from_str(&self.downloads.settle(event)).unwrap()
    }

    /// The completed event the browser sends for `name`, before it is settled.
    fn complete(&self, frame: &str, name: &str, content: &[u8]) -> Value {
        fs::write(self.scratch.held().join(GUID), content).unwrap();
        let begin = json!({"method": "Browser.downloadWillBegin", "params": {
            "frameId": frame, "guid": GUID, "url": format!("{FILES_SITE}/get/{name}"),
            "suggestedFilename": name,
        }});
        assert!(matches!(
            self.downloads.observe(&begin.to_string()),
            Seen::Pass
        ));
        let Seen::Completed(event) = self.downloads.observe(&self.done(content).to_string()) else {
            panic!("a completed download must be kept back from the driver");
        };
        event
    }

    fn done(&self, content: &[u8]) -> Value {
        json!({"method": "Browser.downloadProgress", "params": {
            "guid": GUID, "totalBytes": content.len(), "receivedBytes": content.len(),
            "state": "completed",
            "filePath": self.scratch.held().join(GUID).to_string_lossy(),
        }})
    }

    /// The driver sends downloads of the default context to `folder`.
    fn default_folder(&self, folder: &Path) {
        let command = json!({"id": 8, "method": "Browser.setDownloadBehavior", "params": {
            "behavior": "allow", "downloadPath": folder.to_string_lossy(),
        }});
        let command = parse_command(&command.to_string()).unwrap();
        assert!(self.downloads.rewrite(&command).is_some());
    }
}

fn state(event: &Value) -> &str {
    event["params"]["state"].as_str().unwrap()
}

#[test]
fn the_drivers_download_folder_is_replaced_by_the_holding_folder() {
    let lab = lab(RelayDecision::Forward);
    let command = json!({"id": 3, "method": "Page.setDownloadBehavior", "sessionId": "S9",
        "params": {"behavior": "allow", "downloadPath": "/somewhere/the/driver/chose"}});
    let sent = lab
        .downloads
        .rewrite(&parse_command(&command.to_string()).unwrap())
        .unwrap();
    let sent: Value = serde_json::from_str(&sent).unwrap();
    assert_eq!(sent["id"], 3);
    assert_eq!(sent["sessionId"], "S9");
    assert_eq!(sent["method"], "Browser.setDownloadBehavior");
    assert_eq!(sent["params"]["behavior"], "allowAndName");
    assert_eq!(sent["params"]["eventsEnabled"], true);
    let held = lab.scratch.held();
    assert_eq!(
        sent["params"]["downloadPath"],
        held.to_string_lossy().as_ref()
    );
}

#[test]
fn a_driver_that_refuses_downloads_and_other_commands_pass_unchanged() {
    let lab = lab(RelayDecision::Forward);
    for command in [
        json!({"id": 1, "method": "Browser.setDownloadBehavior", "params": {"behavior": "deny"}}),
        json!({"id": 2, "method": "Page.navigate", "params": {"url": FILES_SITE}}),
    ] {
        let command = parse_command(&command.to_string()).unwrap();
        assert_eq!(lab.downloads.rewrite(&command), None);
    }
}

#[test]
fn an_allowed_download_is_moved_to_the_drivers_folder_under_its_id() {
    let lab = lab(RelayDecision::Forward);
    lab.driver_asks("allowAndName");
    let sent = lab.finish("report.pdf", b"%PDF-1.7 synthetic");
    assert_eq!(state(&sent), "completed");
    let placed = lab.scratch.driver().join(GUID);
    assert_eq!(fs::read(&placed).unwrap(), b"%PDF-1.7 synthetic");
    assert!(!lab.scratch.held().join(GUID).exists());
    assert_eq!(*lab.placed.lock().unwrap(), [placed]);
    let asked = lab.asked.lock().unwrap();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].name, "report.pdf");
    assert_eq!(asked[0].kind, FileKind::Document);
    assert_eq!(asked[0].size, 18);
    assert_eq!(asked[0].site.as_deref(), Some(FILES_SITE));
    assert_eq!(asked[0].sha256.len(), 64);
}

#[test]
fn a_download_kept_by_name_loses_any_folder_part_of_the_suggested_name() {
    let lab = lab(RelayDecision::Forward);
    lab.driver_asks("allow");
    let sent = lab.finish("../../escape.pdf", b"%PDF-1.7");
    assert_eq!(state(&sent), "completed");
    assert!(lab.scratch.driver().join("escape.pdf").exists());
}

#[test]
fn a_refused_download_is_deleted_and_reported_cancelled() {
    let lab = lab(RelayDecision::Hold {
        reason: String::new(),
    });
    lab.driver_asks("allowAndName");
    let sent = lab.finish("tool.exe", b"MZ synthetic");
    assert_eq!(state(&sent), "canceled");
    assert!(!lab.scratch.held().join(GUID).exists());
    assert!(!lab.scratch.driver().join(GUID).exists());
    assert_eq!(lab.asked.lock().unwrap()[0].kind, FileKind::Program);
}

#[test]
fn a_program_named_as_a_document_is_never_handed_over_or_asked_about() {
    let lab = lab(RelayDecision::Forward);
    lab.driver_asks("allowAndName");
    let sent = lab.finish("invoice.pdf", b"MZ synthetic");
    assert_eq!(state(&sent), "canceled");
    assert!(lab.asked.lock().unwrap().is_empty());
    assert!(!lab.scratch.driver().join(GUID).exists());
    assert!(!lab.scratch.held().join(GUID).exists());
}

#[test]
fn a_file_already_in_the_drivers_folder_is_not_replaced() {
    let lab = lab(RelayDecision::Forward);
    lab.driver_asks("allow");
    fs::write(lab.scratch.driver().join("report.pdf"), b"kept").unwrap();
    let sent = lab.finish("report.pdf", b"%PDF-1.7");
    assert_eq!(state(&sent), "canceled");
    assert_eq!(
        fs::read(lab.scratch.driver().join("report.pdf")).unwrap(),
        b"kept"
    );
}

#[test]
fn an_event_whose_id_could_leave_the_folder_is_cancelled_without_touching_files() {
    let lab = lab(RelayDecision::Forward);
    let outside = lab.scratch.0.join("outside");
    fs::write(&outside, b"keep me").unwrap();
    let event = json!({"method": "Browser.downloadProgress",
        "params": {"guid": "../outside", "state": "completed"}});
    let sent: Value = serde_json::from_str(&lab.downloads.settle(event)).unwrap();
    assert_eq!(state(&sent), "canceled");
    assert!(outside.exists());
}

#[test]
fn a_decider_that_knows_nothing_of_downloads_refuses_them() {
    struct Plain;
    impl RelayDecider for Plain {
        fn decide(&mut self, _: &CommandFacts) -> RelayDecision {
            RelayDecision::Forward
        }
    }
    let download = Download {
        url: format!("{FILES_SITE}/a.txt"),
        name: "a.txt".to_owned(),
        site: Some(FILES_SITE.to_owned()),
        kind: FileKind::Document,
        mismatch: false,
        size: 1,
        sha256: String::new(),
        plain: true,
        began: None,
    };
    assert_ne!(Plain.download(&download), RelayDecision::Forward);
}

#[test]
fn progress_that_is_not_complete_passes_straight_through() {
    let lab = lab(RelayDecision::Forward);
    let progress = json!({"method": "Browser.downloadProgress",
        "params": {"guid": GUID, "state": "inProgress", "receivedBytes": 1}});
    assert!(matches!(
        lab.downloads.observe(&progress.to_string()),
        Seen::Pass
    ));
}

const CHILD: &str = "C41LDC41LDC41LDC41LDC41LDC41LD00";

#[test]
fn a_child_frame_download_goes_to_its_pages_folder() {
    let lab = lab(RelayDecision::Forward);
    lab.driver_asks("allow");
    lab.default_folder(&lab.scratch.0.join("default"));
    let frame = json!({"method": "Page.frameAttached", "sessionId": "S1",
        "params": {"frameId": CHILD, "parentFrameId": PAGE}});
    assert!(matches!(
        lab.downloads.observe(&frame.to_string()),
        Seen::Pass
    ));
    let sent = lab.finish_in(CHILD, "notes.txt", b"plain words");
    assert_eq!(state(&sent), "completed");
    let target = lab.scratch.driver().join("notes.txt");
    assert_eq!(fs::read(&target).unwrap(), b"plain words");
    assert_eq!(
        sent["params"]["filePath"],
        target.to_string_lossy().as_ref()
    );
}

#[test]
fn a_download_from_a_frame_of_no_known_page_is_refused_when_folders_differ() {
    let lab = lab(RelayDecision::Forward);
    lab.driver_asks("allow");
    lab.default_folder(&lab.scratch.0.join("default"));
    let sent = lab.finish_in(CHILD, "notes.txt", b"plain words");
    assert_eq!(state(&sent), "canceled");
    assert!(!lab.scratch.held().join(GUID).exists());
    assert!(!lab.scratch.driver().join("notes.txt").exists());
}

#[test]
fn a_folder_the_driver_named_is_made_when_it_does_not_exist() {
    let lab = lab(RelayDecision::Forward);
    let fresh = lab.scratch.0.join("not").join("there");
    lab.default_folder(&fresh);
    let sent = lab.finish("notes.txt", b"plain words");
    assert_eq!(state(&sent), "completed");
    assert_eq!(fs::read(fresh.join("notes.txt")).unwrap(), b"plain words");
}

/// Waits up to five seconds for `done`.
fn eventually(done: impl Fn() -> bool) -> bool {
    for _ in 0..100 {
        if done() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    false
}

#[test]
fn guards_connection_decides_a_download_the_driver_never_hears() {
    let lab = lab(RelayDecision::Hold {
        reason: String::new(),
    });
    let held = lab.scratch.held().join(GUID);
    fs::write(&held, b"plain words").unwrap();
    let begin = json!({"method": "Browser.downloadWillBegin", "params": {
        "frameId": PAGE, "guid": GUID, "url": format!("{FILES_SITE}/get/notes.txt"),
        "suggestedFilename": "notes.txt",
    }});
    lab.downloads.observe_gate(&begin);
    lab.downloads.observe_gate(&lab.done(b"plain words"));
    assert!(eventually(|| !held.exists()), "a refused file is deleted");
    assert_eq!(lab.asked.lock().unwrap().len(), 1);
}

#[test]
fn guards_connection_leaves_a_download_the_driver_hears_to_the_driver() {
    let lab = lab(RelayDecision::Forward);
    lab.driver_asks("allow");
    let held = lab.scratch.held().join(GUID);
    fs::write(&held, b"plain words").unwrap();
    lab.downloads.observe_gate(&lab.done(b"plain words"));
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(held.exists());
    assert!(lab.asked.lock().unwrap().is_empty());
}

#[cfg(unix)]
#[test]
fn a_held_file_that_cannot_be_removed_leaves_no_copy_for_the_driver() {
    use std::os::unix::fs::PermissionsExt;
    let scratch = Scratch::new();
    let holding = scratch.held();
    let held = holding.join("guid");
    fs::write(&held, b"payload").unwrap();
    fs::set_permissions(&holding, fs::Permissions::from_mode(0o555)).unwrap();
    let target = scratch.driver().join("out").join("report.pdf");
    let moved = crate::downloads::move_new(&held, &target);
    fs::set_permissions(&holding, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(moved.is_err());
    assert!(!target.exists());
    assert!(held.exists());
}
