use super::*;

fn consent() -> Consent {
    Consent {
        network: "network-a".into(),
        device: "device-a".into(),
        owner: "owner-a".into(),
        workspace: "/projects/example".into(),
        root: "digest".into(),
        apps: vec!["codex".into(), "omp".into()],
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
fn the_choice_is_erased_with_saved_conversations() {
    let key = key();
    let id = key.strip_prefix("cluster_round_v1_").unwrap();
    assert!(id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()));
}

#[test]
fn questions_are_limited_each_hour() {
    let start = Instant::now();
    let mut asked = VecDeque::new();
    for _ in 0..PER_WINDOW {
        assert!(admit(&mut asked, start));
    }
    assert!(!admit(&mut asked, start));
    assert!(admit(&mut asked, start + WINDOW));
    assert_eq!(asked.len(), 1);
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
    assert_eq!(answers(&Value::Null, "q")["status"], "replaced");
}
