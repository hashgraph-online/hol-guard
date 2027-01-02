use super::*;

fn consent() -> Consent {
    Consent {
        network: "network-a".into(),
        device: "device-a".into(),
        owner: "owner-a".into(),
        workspace: "/projects/example".into(),
        root: "digest".into(),
        apps: vec!["codex".into(), "omp".into()],
        ids: vec!["id-codex".into(), "id-omp".into()],
        inbox: None,
    }
}

fn home() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().canonicalize().unwrap();
    (dir, path)
}

fn entry(at: u64, question: &str) -> Asked {
    Asked {
        at,
        question: question.into(),
        digest: digest(&consent(), "app", question, None),
    }
}

#[test]
fn a_choice_is_kept_until_it_is_turned_off() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path().canonicalize().unwrap();
    assert_eq!(saved(&home).unwrap(), None);
    save(&home, Some(&consent())).unwrap();
    assert_eq!(saved(&home).unwrap(), Some(consent()));
    save(&home, None).unwrap();
    assert_eq!(saved(&home).unwrap(), None);
}

#[test]
fn a_saved_choice_offers_nothing_without_its_cluster() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path().canonicalize().unwrap();
    assert!(!offered(&home));
    save(&home, Some(&consent())).unwrap();
    assert!(!offered(&home), "this home never joined that Cluster");
}

#[test]
fn turning_it_off_needs_no_worker_and_leaves_another_cluster_alone() {
    let (_dir, home) = home();
    save(&home, Some(&consent())).unwrap();
    withdraw(&home, "network-b").unwrap();
    assert_eq!(saved(&home).unwrap(), Some(consent()));
    withdraw(&home, "network-a").unwrap();
    assert_eq!(saved(&home).unwrap(), None);
}

#[test]
fn a_choice_that_cannot_be_read_offers_nothing_and_can_be_cleared() {
    let (_dir, home) = home();
    draft::locked(&home, || {
        draft::persist(&home, &key(), &json!({"network":"network-a"}), 64 * 1024)
    })
    .unwrap();
    assert!(saved(&home).is_err());
    assert!(!offered(&home));
    withdraw(&home, "network-a").unwrap();
    assert_eq!(saved(&home).unwrap(), None);
}

#[test]
fn saved_questions_are_erased_with_saved_conversations() {
    assert_ne!(key(), log_key());
    for key in [key(), log_key()] {
        let id = key.strip_prefix("cluster_round_v1_").unwrap();
        assert!(id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()));
    }
}

#[test]
fn the_hourly_limit_is_read_back_from_disk() {
    let (_dir, home) = home();
    for n in 0..PER_WINDOW {
        assert!(!full(&asked(&home).unwrap(), 5_000));
        record(&home, asked(&home).unwrap(), entry(5_000, &format!("q{n}"))).unwrap();
    }
    let log = asked(&home).unwrap();
    assert!(full(&log, 5_000));
    assert!(full(&log, 5_000 + WINDOW - 1));
    assert!(!full(&log, 5_000 + WINDOW));
    record(&home, log, entry(5_000 + WINDOW, "last")).unwrap();
    let log = asked(&home).unwrap();
    assert_eq!(log.len(), PER_WINDOW);
    assert_eq!(log.last().unwrap().question, "last");
}

#[test]
fn setting_the_clock_back_keeps_the_hourly_limit() {
    let (_dir, home) = home();
    for n in 0..PER_WINDOW {
        record(&home, asked(&home).unwrap(), entry(5_000, &format!("q{n}"))).unwrap();
    }
    let mut log = asked(&home).unwrap();
    settle_clock(&home, &mut log, 1_000).unwrap();
    let log = asked(&home).unwrap();
    assert!(full(&log, 1_000));
    assert!(!full(&log, 1_000 + WINDOW), "they expire on the new clock");
}

#[test]
fn only_the_same_question_counts_as_a_repeat() {
    let choice = consent();
    let soup = digest(&choice, "app", "Soup?", None);
    assert_eq!(soup, digest(&choice, "app", "Soup?", None));
    assert_ne!(soup, digest(&choice, "app", "Soup?", Some("first")));
    assert_ne!(soup, digest(&choice, "app", "Stew?", None));
    assert_ne!(
        soup,
        digest(&choice, "other", "Soup?", None),
        "another app's words"
    );
    let mut other = consent();
    other.apps = vec!["omp".into()];
    other.ids = vec!["id-omp".into()];
    let moved = digest(&other, "app", "Soup?", None);
    assert_ne!(soup, moved, "other apps answer now");
    assert!(within(&entry(100, "q"), 100 + RETRY - 1, RETRY));
    assert!(!within(&entry(100, "q"), 100 + RETRY, RETRY));
    assert!(!within(&entry(100, "q"), 99, RETRY), "the clock went back");
}

#[test]
fn a_question_with_a_key_in_it_is_not_sent() {
    assert!(clean("Should I lease or buy a car?"));
    let key = format!("ghp_{}", "aB3dE5gH7j".repeat(4));
    assert!(!clean(&format!("Why does {key} not work?")));
    use base64::Engine as _;
    let encoded = base64::engine::general_purpose::STANDARD.encode(&key);
    assert!(!clean(&format!("What does {encoded} mean?")), "encoded");
}

#[test]
fn ordinary_questions_are_sent() {
    for text in [
        "How do I keep my password safe?",
        "What changed in commit 3f2a9c1d5e7b8a6f4c0d9e2b1a7f6c5d4e3b2a19?",
        "Is 123e4567-e89b-42d3-a456-426614174000 a valid id?",
        "Is https://example.com/docs/getting-started?tab=install a good guide?",
        "Why does `const token = await getToken()` return undefined?",
        "What does aGVsbG8gd29ybGQsIGhvdyBhcmUgeW91PyE= say?",
    ] {
        assert!(clean(text), "{text}");
    }
}

#[test]
fn an_app_reads_only_the_question_it_asked() {
    let thread = json!({"thread_id":"second","message":"Private question","folders":["/projects/example"],
        "replies":[{"app":"codex","text":"Soup"}],"next":null});
    let other = answers(&thread, "first");
    assert_eq!(other["status"], "replaced");
    assert!(!other.to_string().contains("Soup"));
    let own = answers(&thread, "second");
    assert_eq!(own["status"], "done");
    assert_eq!(own["answers"], thread["replies"]);
    assert!(!own.to_string().contains("/projects/example"));
}

#[test]
fn an_unfinished_question_says_whether_to_wait() {
    let mut thread = json!({"thread_id":"q","replies":[],"next":"codex"});
    assert_eq!(answers(&thread, "q")["status"], "answering");
    assert_eq!(answers(&thread, "q")["waiting_for"], "codex");
    thread["ended"] = json!(true);
    assert_eq!(answers(&thread, "q")["status"], "stopped");
    assert_eq!(answers(&Value::Null, "q")["status"], "gone");
}

fn engine(home: &Path) -> Engine {
    Engine::new(home.to_path_buf(), &Default::default(), None)
}

#[test]
fn a_withdrawn_choice_that_cannot_be_erased_is_refused_until_it_is() {
    let (_dir, home) = home();
    save(&home, Some(&consent())).unwrap();
    let path = crate::encrypted_secret_store::EncryptedFileSecretStore::new(&home).path_for(&key());
    let kept = std::fs::read(&path).unwrap();
    // A folder in its place can be neither overwritten nor deleted as a file.
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    let mut engine = engine(&home);
    engine.ask_withheld = true;
    assert!(engine.forget_ask_for("closed-project").is_err());
    std::fs::remove_dir(&path).unwrap();
    std::fs::write(&path, kept).unwrap();
    assert!(engine.ask_withheld);
    assert_eq!(engine.consented().unwrap_err(), RuntimeError::ScopeDenied);
    // Trying again clears it, though the project is no longer open.
    engine.forget_ask_for("closed-project").unwrap();
    assert!(!engine.ask_withheld);
    assert_eq!(saved(&home).unwrap(), None);
}

#[test]
fn closing_an_unrelated_project_leaves_the_choice_alone() {
    let (_dir, home) = home();
    save(&home, Some(&consent())).unwrap();
    engine(&home).forget_ask_for("unknown").unwrap();
    assert_eq!(saved(&home).unwrap(), Some(consent()));
}
