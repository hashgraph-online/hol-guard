use super::{
    answer, fits, folder, known_not_to_fit, recheck_with, record_refusal, record_slow,
    record_too_large, refused, Fit, Memory, Search, ANSWER_AGE, REFUSALS, SLOW_RETRY_AGE,
};
use std::path::{Path, PathBuf};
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
    Box::new(move || if fits { Fit::Fits } else { Fit::Refused })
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
    let slow: Search = Box::new(move || {
        let _ = held.recv();
        Fit::Refused
    });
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
    memory.folders.lock().unwrap().get_mut(&key).unwrap().answer = Some((Fit::Fits, old));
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

fn aged_note(guard: &std::path::Path) -> PathBuf {
    note_of_age(guard, super::REFUSAL_AGE)
}

fn note_of_age(guard: &std::path::Path, age: Duration) -> PathBuf {
    let notes = std::fs::read_dir(guard.join(REFUSALS)).unwrap();
    let note = notes.flatten().next().unwrap().path();
    let old = std::time::SystemTime::now() - age - Duration::from_secs(5);
    let file = std::fs::File::options().write(true).open(&note).unwrap();
    file.set_modified(old).unwrap();
    note
}

/// Wait until no search runs, so its effect on the note can be read.
fn settled(memory: &Memory) {
    let folders = memory.folders.lock().unwrap();
    let busy = |folders: &mut std::collections::HashMap<_, super::Slot>| {
        folders.values().any(|slot| slot.searching)
    };
    drop(memory.answered.wait_timeout_while(folders, LONG, busy));
}

#[test]
fn a_folder_refused_for_its_size_stays_out_until_a_search_finds_it_smaller() {
    let root = Root::new("size");
    let (workspace, guard) = (root.0.join("ws"), root.0.join("guard"));
    let memory: Arc<Memory> = Arc::default();
    assert!(record_too_large(&guard, &workspace));
    // A recent note is not checked again.
    recheck_with(&memory, &guard, &workspace, says(true));
    settled(&memory);
    assert!(refused(Some(&guard), &workspace));

    // Still too large: the note stands past its age and is renewed.
    let note = aged_note(&guard);
    assert!(refused(Some(&guard), &workspace));
    recheck_with(&memory, &guard, &workspace, says(false));
    settled(&memory);
    assert!(super::recent(super::written(&note).unwrap()));
    assert!(refused(Some(&guard), &workspace));

    // Another refusal does not shorten it.
    assert!(record_refusal(&guard, &workspace));
    aged_note(&guard);
    assert!(refused(Some(&guard), &workspace));

    // Small enough now.
    let memory: Arc<Memory> = Arc::default();
    recheck_with(&memory, &guard, &workspace, says(true));
    settled(&memory);
    assert!(!refused(Some(&guard), &workspace));
}

/// One slow search on a busy machine leaves the same note as a folder that is
/// too large, so the folder is not kept out for an hour before the next look.
#[test]
fn a_folder_refused_for_its_size_is_searched_again_within_the_hour() {
    let root = Root::new("retry");
    let (workspace, guard) = (root.0.join("ws"), root.0.join("guard"));
    let memory: Arc<Memory> = Arc::default();
    assert!(record_too_large(&guard, &workspace));
    let note = note_of_age(&guard, super::RETRY_AGE);
    assert!(super::recent(super::written(&note).unwrap()));
    assert!(refused(Some(&guard), &workspace));
    recheck_with(&memory, &guard, &workspace, says(true));
    settled(&memory);
    assert!(!refused(Some(&guard), &workspace));
}

/// A search that ran out of time says how busy the machine was, so the folder
/// is looked at again within minutes, and is never kept out for good.
#[test]
fn a_folder_too_slow_to_search_once_is_searched_again_within_minutes() {
    let root = Root::new("slow");
    let (workspace, guard) = (root.0.join("ws"), root.0.join("guard"));
    let memory: Arc<Memory> = Arc::default();
    assert!(record_slow(&guard, &workspace));
    recheck_with(&memory, &guard, &workspace, says(true));
    settled(&memory);
    assert!(refused(Some(&guard), &workspace));

    // Still too slow: the note is renewed.
    let note = note_of_age(&guard, SLOW_RETRY_AGE);
    recheck_with(&memory, &guard, &workspace, Box::new(|| Fit::Slow));
    settled(&memory);
    let written = super::written(&note).unwrap();
    assert!(super::younger_than(written, SLOW_RETRY_AGE));
    assert!(refused(Some(&guard), &workspace));

    // It ages like any other refusal when nothing looks again.
    let note = aged_note(&guard);
    assert!(!refused(Some(&guard), &workspace));
    std::fs::remove_file(note).unwrap();

    // In time now.
    assert!(record_slow(&guard, &workspace));
    note_of_age(&guard, SLOW_RETRY_AGE);
    let memory: Arc<Memory> = Arc::default();
    recheck_with(&memory, &guard, &workspace, says(true));
    settled(&memory);
    assert!(!refused(Some(&guard), &workspace));
}

#[test]
fn a_slow_search_does_not_shorten_a_note_on_the_size_until_it_is_looked_at() {
    let root = Root::new("slow-size");
    let (workspace, guard) = (root.0.join("ws"), root.0.join("guard"));
    let memory: Arc<Memory> = Arc::default();
    assert!(record_too_large(&guard, &workspace));
    assert!(record_slow(&guard, &workspace));
    let note = note_of_age(&guard, SLOW_RETRY_AGE);
    recheck_with(&memory, &guard, &workspace, says(true));
    settled(&memory);
    assert!(super::says_too_large(&note));

    // A look that runs out of time says the size is not known after all.
    note_of_age(&guard, super::RETRY_AGE);
    recheck_with(&memory, &guard, &workspace, Box::new(|| Fit::Slow));
    settled(&memory);
    assert!(super::says_slow(&note));
    assert!(refused(Some(&guard), &workspace));
}

/// A search that could not read an entry says nothing of the size or the time.
#[test]
fn a_search_that_could_not_tell_leaves_the_note_as_it_is() {
    let root = Root::new("unknown");
    let (workspace, guard) = (root.0.join("ws"), root.0.join("guard"));
    for (record, says) in [
        (
            record_slow as fn(&Path, &Path) -> bool,
            super::says_slow as fn(&Path) -> bool,
        ),
        (record_too_large, super::says_too_large),
    ] {
        let memory: Arc<Memory> = Arc::default();
        assert!(record(&guard, &workspace));
        let note = note_of_age(&guard, super::RETRY_AGE);
        recheck_with(&memory, &guard, &workspace, Box::new(|| Fit::Unknown));
        settled(&memory);
        assert!(says(&note));
        let written = super::written(&note).unwrap();
        assert!(super::younger_than(written, SLOW_RETRY_AGE));
        std::fs::remove_file(note).unwrap();
    }
}

/// A slow answer is replaced sooner than one about the folder itself.
#[test]
fn a_slow_answer_is_searched_again_after_a_minute() {
    let root = Root::new("slow-answer");
    let memory: Arc<Memory> = Arc::default();
    let key = folder(&root.0.join("ws")).unwrap();
    let Some(old) = Instant::now().checked_sub(SLOW_RETRY_AGE) else {
        return;
    };
    for (kept, again) in [
        (Fit::Refused, false),
        (Fit::Slow, true),
        (Fit::Unknown, true),
    ] {
        memory.folders.lock().unwrap().clear();
        assert!(!answer(&memory, key.clone(), says(false), LONG));
        memory.folders.lock().unwrap().get_mut(&key).unwrap().answer = Some((kept, old));
        assert!(!answer(&memory, key.clone(), says(true), LONG));
        settled(&memory);
        assert_eq!(answer(&memory, key.clone(), says(true), LONG), again);
    }
}

#[test]
fn an_answer_from_before_a_slow_note_does_not_put_the_search_off() {
    let root = Root::new("before-the-note");
    let (workspace, guard) = (root.0.join("ws"), root.0.join("guard"));
    let memory: Arc<Memory> = Arc::default();
    let key = folder(&workspace).unwrap();
    let Some(old) = Instant::now().checked_sub(SLOW_RETRY_AGE) else {
        return;
    };
    assert!(answer(&memory, key.clone(), says(true), LONG));
    memory.folders.lock().unwrap().get_mut(&key).unwrap().answer = Some((Fit::Fits, old));
    assert!(record_slow(&guard, &workspace));
    let note = note_of_age(&guard, SLOW_RETRY_AGE);
    recheck_with(&memory, &guard, &workspace, says(true));
    settled(&memory);
    assert!(!note.exists());
}

#[test]
fn a_refusal_for_another_reason_still_ages() {
    let root = Root::new("aged");
    let (workspace, guard) = (root.0.join("ws"), root.0.join("guard"));
    assert!(record_refusal(&guard, &workspace));
    assert!(refused(Some(&guard), &workspace));
    aged_note(&guard);
    assert!(!refused(Some(&guard), &workspace));
}

#[test]
fn a_refusal_during_the_search_is_kept() {
    let root = Root::new("meanwhile");
    let (workspace, guard) = (root.0.join("ws"), root.0.join("guard"));
    let memory: Arc<Memory> = Arc::default();
    assert!(record_too_large(&guard, &workspace));
    aged_note(&guard);
    let (home, folder) = (guard.clone(), workspace.clone());
    let refuses: Search = Box::new(move || {
        assert!(record_too_large(&home, &folder));
        Fit::Fits
    });
    recheck_with(&memory, &guard, &workspace, refuses);
    settled(&memory);
    assert!(refused(Some(&guard), &workspace));
}

#[test]
fn a_session_folder_known_not_to_fit_is_not_searched_for_every_hook() {
    let root = Root::new("session");
    let workspace = root.0.join("ws");
    let memory: Arc<Memory> = Arc::default();
    assert!(!known_not_to_fit(&memory, &workspace));
    let key = folder(&workspace).unwrap();
    assert!(!answer(&memory, key.clone(), says(false), LONG));
    assert!(known_not_to_fit(&memory, &workspace));
    if let Some(old) = Instant::now().checked_sub(ANSWER_AGE) {
        memory.folders.lock().unwrap().get_mut(&key).unwrap().answer = Some((Fit::Refused, old));
        assert!(known_not_to_fit(&memory, &workspace));
    }
    // A command that needs the folder still has it searched again.
    memory.folders.lock().unwrap().clear();
    assert!(answer(&memory, key, says(true), LONG));
    assert!(!known_not_to_fit(&memory, &workspace));
}
