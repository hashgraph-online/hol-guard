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
    let mut held = |email: &str| session.check_body(&body(email), ELSEWHERE, true).is_some();
    assert!(!held(&long));
    assert!(!held(&long.to_uppercase()));
    assert!(held(&long.replace("team@", "team.a1@")));
}

#[test]
fn a_mark_before_a_sign_in_address_may_be_part_of_it() {
    for (shown, sent) in [
        ("_dana.reyes@post.example", "_dana.reyes%40post.example"),
        ("_dana.reyes@post.example_", "dana.reyes%40post.example"),
        ("-dana.reyes@post.example", "dana.reyes%40post.example"),
    ] {
        let mut session = LeakSession::default();
        let page = LeakPlace::Site("mail.example".to_owned());
        session.note_private(&page, &format!("From {shown}\n"));
        let body = format!("user={sent}");
        assert_eq!(session.check_body(&body, ELSEWHERE, true), None, "{body}");
    }
}

/// A script of the agent can send a list of contacts in one form or one after the other.
#[test]
fn a_person_signs_in_with_two_addresses_at_most() {
    let page = LeakPlace::Site("mail.example".to_owned());
    let contacts = ["ana.lind", "bo.marsh", "cy.north"].map(|name| format!("{name}@post.example"));
    let field = |email: &String| format!("user={}", email.replace('@', "%40"));
    let read = || {
        let mut session = LeakSession::default();
        session.note_private(&page, &contacts.join("\n"));
        session
    };
    let all = contacts.iter().map(field).collect::<Vec<_>>().join("&");
    assert!(read().check_body(&all, ELSEWHERE, true).is_some());
    let mut session = read();
    let mut held = |email| session.check_body(&field(email), ELSEWHERE, true).is_some();
    let one_by_one = contacts.iter().chain(&contacts).map(&mut held);
    let one_by_one: Vec<_> = one_by_one.collect();
    assert_eq!(one_by_one, [false, false, true, false, false, true]);
    // What the person sends without a script is theirs.
    assert_eq!(read().check_body(&all, ELSEWHERE, false), None);
}
