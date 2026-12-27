use super::*;

const EMAIL: &str = "dana.reyes@post.example";
const RECORD: &str = "QX-773159-LMN";
const ELSEWHERE: &str = "https://collect.example/form";

/// A session that read an email address and a record number on a private page.
fn session() -> LeakSession {
    let mut session = LeakSession::default();
    let page = LeakPlace::Site("mail.example".to_owned());
    session.note_private(&page, &format!("From {EMAIL}\nRecord {RECORD}\n"));
    session
}

fn is_held(body: &str) -> bool {
    session().check_body(body, ELSEWHERE, true).is_some()
}

#[test]
fn a_form_is_read_in_its_names_and_its_texts() {
    for body in [
        "note=QX-773159-LMN",
        "QX-773159-LMN=ok",
        "note=ok&QX%2D773159%2DLMN=",
        "QX-773=1&159-LMN=2",
        "QX%2D773159%2DLMN",
    ] {
        assert!(is_held(body), "{body}");
    }
    assert!(!is_held("note=ok&user=1"));
}

#[test]
fn only_an_address_read_as_a_whole_is_a_sign_in_address() {
    assert!(!is_held("user=dana.reyes%40post.example&go=1"));
    for body in [
        "note=QX-773159-LMN%40x",
        "note=QX-773159-LMN%40post.example",
        "note=QX-773159-LMN%2Bdana.reyes%40post.example",
        // A text written as an address of its own is not one that was read.
        "note=QX773159%40L.MN",
    ] {
        assert!(is_held(body), "{body}");
    }
}

#[test]
fn a_long_sign_in_address_is_known_as_a_whole() {
    let long = format!(
        "dana.reyes{}@post.example",
        "-of-the-harbour-team".repeat(4)
    );
    let mut session = LeakSession::default();
    let page = LeakPlace::Site("mail.example".to_owned());
    session.note_private(&page, &format!("From {long}\n"));
    let body = |email: &str| format!("user={}&go=1", email.replace('@', "%40"));
    let held = |email: &str| session.check_body(&body(email), ELSEWHERE, true).is_some();
    assert!(!held(&long));
    assert!(!held(&long.to_uppercase()));
    assert!(held(&long.replace("team@", "team.a1@")));
}
