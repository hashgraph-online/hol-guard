use super::{answer, fits, folder, record_refusal, refused, Memory, Search, ANSWER_AGE, REFUSALS};
use std::path::PathBuf;
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Root(PathBuf);

impl Root {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("guard-fit-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("ws")).unwrap();
        std::fs::create_dir_all(root.join("guard")).unwrap();
        Self(root)
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn says(fits: bool) -> Search {
    Box::new(move || fits)
}

const LONG: Duration = Duration::from_secs(10);

#[test]
fn a_finished_search_is_remembered() {
    let root = Root::new("remember");
    let memory: Arc<Memory> = Arc::default();
    let key = folder(&root.0.join("ws")).unwrap();
    assert!(answer(&memory, key.clone(), says(true), LONG));
    assert!(answer(&memory, key, says(false), LONG));
}

#[test]
fn an_unfinished_or_failed_search_keeps_the_review() {
    let root = Root::new("unfinished");
    let memory: Arc<Memory> = Arc::default();
    let key = folder(&root.0.join("ws")).unwrap();
    let (release, held) = mpsc::channel::<()>();
    let slow: Search = Box::new(move || held.recv().is_ok());
    assert!(!answer(
        &memory,
        key.clone(),
        slow,
        Duration::from_millis(20)
    ));
    // One search at a time: the second is not started.
    assert!(!answer(&memory, key, says(true), Duration::from_millis(20)));
    drop(release);
    let failed = folder(&root.0.join("guard")).unwrap();
    let panics: Search = Box::new(|| panic!("search failed"));
    assert!(!answer(&memory, failed, panics, LONG));
}

#[test]
fn an_expired_answer_is_not_used() {
    let root = Root::new("expired");
    let memory: Arc<Memory> = Arc::default();
    let key = folder(&root.0.join("ws")).unwrap();
    assert!(answer(&memory, key.clone(), says(true), LONG));
    let Some(old) = Instant::now().checked_sub(ANSWER_AGE) else {
        return;
    };
    memory.folders.lock().unwrap().get_mut(&key).unwrap().answer = Some((true, old));
    assert!(!answer(&memory, key, says(false), LONG));
}

#[test]
fn a_refused_launch_keeps_the_folder_out_until_the_note_ages() {
    let root = Root::new("refused");
    let (workspace, guard) = (root.0.join("ws"), root.0.join("guard"));
    assert!(fits(Some(&guard), &workspace, None));
    assert!(record_refusal(&guard, &workspace));
    assert!(!fits(Some(&guard), &workspace, None));
    // Whatever the note holds, it can only keep the review.
    let note = std::fs::read_dir(guard.join(REFUSALS)).unwrap();
    let note = note.flatten().next().unwrap().path();
    std::fs::write(&note, b"fits\n").unwrap();
    assert!(refused(Some(&guard), &workspace));
    std::fs::remove_file(note).unwrap();
    assert!(!refused(Some(&guard), &workspace));
}
