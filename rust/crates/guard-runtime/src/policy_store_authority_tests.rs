use super::*;
use std::sync::atomic::AtomicUsize;

#[test]
fn watcher_samples_fingerprint_after_observed_lock() {
    let unique = crate::unique_nanos::unique_nanos();
    let path = std::env::temp_dir().join(format!(
        "hol-guard-authority-watch-{}-{unique}.json",
        std::process::id()
    ));
    fs::write(&path, b"old-authority").unwrap();

    let observed = Arc::new(Mutex::new(authority_fingerprint(&path)));
    let changed = Arc::new(AtomicBool::new(false));
    let samples = Arc::new(AtomicUsize::new(0));
    let hook_samples = Arc::clone(&samples);
    let (sampled_tx, sampled_rx) = std::sync::mpsc::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel();
    start_authority_watcher_with_sample_hook(
        path.clone(),
        Arc::clone(&observed),
        Arc::downgrade(&changed),
        move || {
            let sample = hook_samples.fetch_add(1, Ordering::SeqCst) + 1;
            let _ = sampled_tx.send(sample);
            if sample == 1 {
                resume_rx.recv().unwrap();
            }
        },
    );

    assert_eq!(sampled_rx.recv().unwrap(), 1);
    assert!(matches!(
        observed.try_lock(),
        Err(std::sync::TryLockError::WouldBlock)
    ));
    resume_tx.send(()).unwrap();

    let sample_floor = {
        let mut expected = observed.lock().unwrap();
        fs::write(&path, b"new-authority").unwrap();
        *expected = authority_fingerprint(&path);
        changed.store(false, Ordering::SeqCst);
        samples.load(Ordering::SeqCst)
    };
    while sampled_rx.recv().unwrap() <= sample_floor {}
    drop(observed.lock().unwrap());
    assert!(!changed.load(Ordering::SeqCst));

    drop(changed);
    let _ = fs::remove_file(path);
}

#[test]
fn authority_check_samples_fingerprint_after_observed_lock() {
    let unique = crate::unique_nanos::unique_nanos();
    let path = std::env::temp_dir().join(format!(
        "hol-guard-authority-check-{}-{unique}.json",
        std::process::id()
    ));
    fs::write(&path, b"old-authority").unwrap();
    let observed = Arc::new(Mutex::new(authority_fingerprint(&path)));

    // A push holds the record while it replaces the file.
    let mut record = observed.lock().unwrap();
    let (sampled_tx, sampled_rx) = std::sync::mpsc::channel();
    let check = {
        let observed = Arc::clone(&observed);
        let path = path.clone();
        std::thread::spawn(move || {
            sampled_under_lock(&observed, || {
                let _ = sampled_tx.send(());
                authority_fingerprint(&path)
            })
        })
    };
    // Sampling now would pair the old file with the record the push is
    // about to write.
    assert!(sampled_rx
        .recv_timeout(std::time::Duration::from_millis(100))
        .is_err());
    fs::write(&path, b"replacement-authority").unwrap();
    *record = authority_fingerprint(&path);
    drop(record);

    assert!(check.join().unwrap());
    assert!(sampled_rx.recv().is_ok());
    let _ = fs::remove_file(&path);
}

#[test]
fn watcher_detects_in_place_rewrite_atomic_rename_and_creation() {
    use std::io::{Seek, SeekFrom, Write};
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("authority.json");
    fs::write(&path, b"authority-v1").unwrap();

    let observed = Arc::new(Mutex::new(authority_fingerprint(&path)));
    let changed = Arc::new(AtomicBool::new(false));
    let (sampled_tx, sampled_rx) = std::sync::mpsc::channel();
    start_authority_watcher_with_sample_hook(
        path.clone(),
        Arc::clone(&observed),
        Arc::downgrade(&changed),
        move || {
            let _ = sampled_tx.send(());
        },
    );
    sampled_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(!changed.load(Ordering::SeqCst));

    // 1. Same-size in-place overwrite.
    let mut file = fs::OpenOptions::new().write(true).open(&path).unwrap();
    file.seek(SeekFrom::Start(11)).unwrap();
    file.write_all(b"2").unwrap();
    file.sync_all().unwrap();
    drop(file);
    let deadline = Instant::now() + Duration::from_secs(2);
    while !changed.load(Ordering::SeqCst) {
        assert!(
            Instant::now() < deadline,
            "watcher missed same-size in-place rewrite"
        );
        thread::sleep(Duration::from_millis(5));
    }

    // Reset observed state, then test atomic rename replacement.
    {
        let mut expected = observed.lock().unwrap();
        *expected = authority_fingerprint(&path);
        changed.store(false, Ordering::SeqCst);
    }
    let tmp = dir.path().join("authority.tmp");
    fs::write(&tmp, b"authority-v3").unwrap();
    fs::rename(&tmp, &path).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while !changed.load(Ordering::SeqCst) {
        assert!(Instant::now() < deadline, "watcher missed atomic rename");
        thread::sleep(Duration::from_millis(5));
    }

    // Reset to absent file, then create it and confirm creation is detected.
    {
        let mut expected = observed.lock().unwrap();
        fs::remove_file(&path).unwrap();
        *expected = None;
        changed.store(false, Ordering::SeqCst);
    }
    // Wait for watcher to settle on absent state, then create the file.
    thread::sleep(Duration::from_millis(20));
    {
        let mut expected = observed.lock().unwrap();
        *expected = None;
        changed.store(false, Ordering::SeqCst);
    }
    fs::write(&path, b"authority-v4").unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while !changed.load(Ordering::SeqCst) {
        assert!(Instant::now() < deadline, "watcher missed file creation");
        thread::sleep(Duration::from_millis(5));
    }

    drop(changed);
}

#[test]
fn idle_watcher_does_not_busy_poll_at_high_frequency() {
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("idle-authority.json");
    fs::write(&path, b"steady-state-authority").unwrap();

    let observed = Arc::new(Mutex::new(authority_fingerprint(&path)));
    let changed = Arc::new(AtomicBool::new(false));
    let samples = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&samples);
    let (first_tx, first_rx) = std::sync::mpsc::channel();
    start_authority_watcher_with_sample_hook(
        path.clone(),
        Arc::clone(&observed),
        Arc::downgrade(&changed),
        move || {
            if counter.fetch_add(1, Ordering::SeqCst) == 0 {
                let _ = first_tx.send(());
            }
        },
    );
    first_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    let started = Instant::now();
    let start_samples = samples.load(Ordering::SeqCst);
    thread::sleep(Duration::from_millis(200));
    let delta = samples.load(Ordering::SeqCst).saturating_sub(start_samples);
    let elapsed = started.elapsed();
    // Scale the bound by measured elapsed time (fastest fallback is 100 ms;
    // previously a 5 ms loop sampled ~200 times/sec).
    let max_samples = usize::try_from(elapsed.as_millis() / 100)
        .unwrap_or(usize::MAX)
        .saturating_add(4);
    assert!(
        delta <= max_samples,
        "idle watcher sampled {delta} times in {elapsed:?} (limit {max_samples}); expected event-driven/low-rate idle"
    );
    assert!(!changed.load(Ordering::SeqCst));
    drop(changed);
}
