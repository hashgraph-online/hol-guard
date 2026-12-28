//! Tests of "Stay signed in here".

use super::super::tests::{plain, Room};
use super::super::Begun;
use super::*;

/// The registrable name of the shop.
const SITE: &str = "example-shop.com";
const HERE: &str = "https://www.example-shop.com";

fn cookie(name: &str, value: &str, domain: &str) -> Value {
    json!({
        "name": name, "value": value, "domain": domain, "path": "/", "secure": true,
        "httpOnly": true, "session": true, "expires": -1.0, "size": 9,
    })
}

fn load(url: &str, context: &str) -> PageLoad {
    PageLoad {
        url: url.to_owned(),
        method: "GET".to_owned(),
        source: None,
        redirected: false,
        context: context.to_owned(),
        body: Default::default(),
    }
}

/// A browser with the person signed in on the shop, after they gave it back.
fn signed_in() -> Room {
    let room = Room::new();
    room.stand.show(vec![Some(plain(HERE))]);
    *room.stand.cookies.lock().unwrap() = vec![
        cookie("sid", "first", "www.example-shop.com"),
        cookie("wide", "second", ".example-shop.com"),
        cookie("other", "third", ".example-news.com"),
    ];
    room.begin();
    assert!(room.give_back());
    room
}

fn until(what: &str, mut is_so: impl FnMut() -> bool) {
    for _ in 0..1000 {
        if is_so() {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("never: {what}");
}

fn offered(room: &Room) -> Option<offer::Offer> {
    let store = crate::browser_live::open(room.home.path()).unwrap();
    let names = BTreeSet::from([room.session().key]);
    offer::standing(&store.connection, &names, crate::browser_live::now_unix()).unwrap()
}

fn say(room: &Room, keep: bool) -> bool {
    let store = crate::browser_live::open(room.home.path()).unwrap();
    let names = BTreeSet::from([room.session().key]);
    let now = crate::browser_live::now_unix();
    let id = offered(room).map_or(String::new(), |offer| offer.id);
    offer::answer(&store.connection, &names, &id, keep, now).unwrap()
}

/// Another process with the same home and secret store.
fn next_day(room: &Room) -> Arc<Desk> {
    Arc::new(Desk::new(
        room.stand.clone(),
        Duration::from_millis(5),
        Box::new(room.vault.clone()),
    ))
}

#[test]
fn a_sign_in_is_kept_only_after_a_yes_and_only_for_its_site() {
    let room = signed_in();
    until("an offer", || offered(&room).is_some());
    let offer = offered(&room).unwrap();
    assert_eq!((offer.site.as_str(), offer.state), (SITE, State::Offered));
    assert_eq!(room.vault.len(), 0);
    assert!(!kept::is_kept(room.home.path(), SITE));
    assert!(say(&room, true));
    until("a kept site", || kept::is_kept(room.home.path(), SITE));
    until("the end of the offer", || offered(&room).is_none());

    let desk = next_day(&room);
    let set = desk.sign_in_for(room.home.path(), &load(HERE, "tabs-1"));
    let named = |name: &str| set.iter().find(|cookie| cookie["name"] == name);
    assert_eq!(set.len(), 2);
    let own = named("sid").unwrap();
    assert_eq!(own["url"], "https://www.example-shop.com/");
    assert!(own.get("domain").is_none() && own.get("expires").is_none());
    assert_eq!(own["httpOnly"], true);
    assert_eq!(named("wide").unwrap()["domain"], ".example-shop.com");
    assert_eq!(desk.restored(), [SITE]);
}

#[test]
fn nothing_is_kept_without_a_yes() {
    let room = signed_in();
    until("an offer", || offered(&room).is_some());
    assert!(say(&room, false));
    assert!(offered(&room).is_none());
    assert!(!say(&room, true), "a no is final");

    let closed = signed_in();
    until("an offer", || offered(&closed).is_some());
    closed
        .stand
        .closed
        .store(true, std::sync::atomic::Ordering::SeqCst);
    until("no offer", || offered(&closed).is_none());
    for room in [room, closed] {
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(room.vault.len(), 0);
        assert!(!kept::is_kept(room.home.path(), SITE));
    }
}

#[test]
fn a_new_turn_takes_the_offer_of_the_last_one_back() {
    let room = signed_in();
    until("an offer", || offered(&room).is_some());
    room.begin();
    until("no offer", || offered(&room).is_none());
    assert!(!say(&room, true));
}

/// A turn that ended just before another one began has no offer to make.
#[test]
fn an_older_turn_makes_no_offer_during_a_newer_one() {
    let room = signed_in();
    until("an offer", || offered(&room).is_some());
    let older = room.desk.turns();
    room.begin();
    until("no offer", || offered(&room).is_none());
    let (desk, session) = (Arc::clone(&room.desk), room.session());
    let late = std::thread::spawn(move || desk.offer_to_keep(&session, None, older));
    // One that made an offer would wait for its answer.
    until("nothing to wait for", || late.is_finished());
    assert!(offered(&room).is_none());
}

#[test]
fn the_offer_is_about_the_site_the_person_signed_in_on() {
    let on = |pages: &[&str], named: Option<&str>| {
        let room = Room::new();
        room.stand
            .show(pages.iter().map(|page| Some(plain(page))).collect());
        room.desk.signed_in_on(named)
    };
    let news = "https://www.example-news.com";
    let shop = Some(SITE.to_owned());
    assert_eq!(on(&[HERE], None), shop);
    assert_eq!(on(&[HERE, "https://help.example-shop.com"], None), shop);
    assert_eq!(on(&[HERE, news], Some("login.example-shop.com")), shop);
    // Guard does not guess.
    assert_eq!(on(&[HERE, news], None), None);
    // A company's sign-in service opens the person's other sites too.
    assert_eq!(on(&["https://accounts.google.com"], None), None);
    assert_eq!(on(&["https://accounts.google.com", HERE], None), shop);
    assert_eq!(on(&["http://www.example-shop.com"], None), None);
    assert_eq!(on(&[], None), None);
}

#[test]
fn a_sign_in_is_put_back_once_before_the_first_page_of_a_set_of_tabs() {
    let room = Room::new();
    let home = room.home.path();
    let cookies = [cookie("sid", "first", ".example-shop.com")];
    let now = crate::browser_live::now_unix();
    assert_eq!(
        kept::keep(&room.vault, home, SITE, &cookies, true, now),
        Ok(true)
    );
    let desk = next_day(&room);
    let count = |load: &PageLoad| desk.sign_in_for(home, load).len();
    assert_eq!(count(&load("https://www.example-news.com/", "tabs-1")), 0);
    assert_eq!(count(&load(HERE, "tabs-1")), 1);
    assert_eq!(count(&load(HERE, "tabs-1")), 0);
    assert_eq!(count(&load(HERE, "tabs-2")), 1);
    // Not in the clear, and the page that answers with the safe address is still the first.
    assert_eq!(count(&load("http://www.example-shop.com/", "tabs-3")), 0);
    assert_eq!(count(&load(HERE, "tabs-3")), 1);
    // Not with a form, and not after such a page was open.
    let mut form = load(HERE, "tabs-4");
    form.method = "POST".to_owned();
    assert_eq!(count(&form), 0);
    assert_eq!(count(&load(HERE, "tabs-4")), 0);
}

#[test]
fn a_sign_out_forgets_the_site_only_when_the_open_page_shows_it() {
    let room = signed_in();
    until("an offer", || offered(&room).is_some());
    assert!(say(&room, true));
    until("a kept site", || kept::is_kept(room.home.path(), SITE));
    let pages = room.stand.pages.lock().unwrap().clone();
    // The site's last tab is closed, or a tab does not answer: neither is a sign-out.
    let unknown: Vec<_> = pages.iter().cloned().chain([None]).collect();
    for other in [vec![Some(plain("https://www.example.org"))], unknown] {
        *room.stand.pages.lock().unwrap() = other;
        room.stand.cookies.lock().unwrap().clear();
        std::thread::sleep(Duration::from_millis(400));
        assert!(kept::is_kept(room.home.path(), SITE));
    }
    *room.stand.pages.lock().unwrap() = pages;
    until("no kept site", || !kept::is_kept(room.home.path(), SITE));
    assert_eq!(room.vault.len(), 0);
}

#[test]
fn a_browser_given_back_on_a_sign_in_page_offers_nothing() {
    let room = signed_in();
    until("an offer", || offered(&room).is_some());
    assert!(say(&room, false));
    let mut page = plain("https://www.example-shop.com");
    page.password = true;
    *room.stand.pages.lock().unwrap() = vec![Some(page)];
    assert_eq!(room.desk.signed_in_on(Some(SITE)), None);
    assert_eq!(room.desk.signed_in_on(None), None);
}

#[test]
fn the_cookies_of_a_company_sign_in_are_never_kept() {
    let every = [
        cookie("sid", "a", ".google.com"),
        cookie("sid", "b", "accounts.google.com"),
        cookie("sid", "c", ".accounts.google.com"),
    ];
    assert_eq!(cookies_of(&every, "google.com"), every[..1]);
}

#[test]
fn newer_cookies_are_kept_until_the_person_chooses_forget() {
    let room = signed_in();
    until("an offer", || offered(&room).is_some());
    assert!(say(&room, true));
    until("a kept site", || kept::is_kept(room.home.path(), SITE));
    let value = || {
        let now = crate::browser_live::now_unix();
        let held = kept::take_out(&room.vault, room.home.path(), SITE, now).unwrap();
        held.map(|cookies| cookies[0]["value"].clone())
    };
    *room.stand.cookies.lock().unwrap() = vec![cookie("sid", "renewed", "www.example-shop.com")];
    until("the newer cookie", || value() == Some(json!("renewed")));
    assert_eq!(kept::forget(&room.vault, room.home.path(), SITE), Ok(true));
    *room.stand.cookies.lock().unwrap() = vec![cookie("sid", "later", "www.example-shop.com")];
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(value(), None);
    assert_eq!(room.vault.len(), 0);
}

#[test]
fn a_sign_in_without_cookies_says_that_it_was_not_kept() {
    let room = signed_in();
    until("an offer", || offered(&room).is_some());
    room.stand.cookies.lock().unwrap().clear();
    assert!(say(&room, true));
    until("a failure", || {
        offered(&room).is_some_and(|offer| offer.site == SITE && offer.state == State::Failed)
    });
    assert!(!kept::is_kept(room.home.path(), SITE));
}

#[test]
fn a_cookie_that_only_lasts_longer_is_not_a_new_one() {
    let at = |expires: f64, value: &str| {
        let mut cookie = cookie("sid", value, ".example-shop.com");
        cookie["expires"] = json!(expires);
        digest(&[cookie])
    };
    let day = 24.0 * 60.0 * 60.0;
    assert_eq!(at(10.0 * day, "a"), at(10.0 * day + 60.0, "a"));
    assert_ne!(at(10.0 * day, "a"), at(12.0 * day, "a"));
    assert_ne!(at(10.0 * day, "a"), at(10.0 * day, "b"));
    let mut open = cookie("sid", "a", ".example-shop.com");
    let before = digest(&[open.clone()]);
    open["httpOnly"] = json!(!open["httpOnly"].as_bool().unwrap_or(false));
    assert_ne!(digest(&[open]), before);
}

#[test]
fn a_part_of_the_cookies_is_never_kept_as_the_sign_in() {
    let room = signed_in();
    until("an offer", || offered(&room).is_some());
    let home = room.home.path();
    let turn = room.desk.turns();
    let show = |last: Option<Page>| room.stand.show(vec![Some(plain(HERE)), last]);
    // One set of tabs does not say what it holds.
    show(None);
    assert!(!room.desk.keep(turn, home, SITE));
    assert!(!kept::is_kept(home, SITE));
    show(Some(plain(HERE)));
    assert!(room.desk.keep(turn, home, SITE));

    let sid = || {
        let set = next_day(&room).sign_in_for(home, &load(HERE, "tabs-1"));
        set.iter()
            .find(|one| one["name"] == "sid")
            .cloned()
            .unwrap()["value"]
            .clone()
    };
    show(None);
    *room.stand.cookies.lock().unwrap() = vec![cookie("sid", "part", "www.example-shop.com")];
    room.desk.refresh(home);
    assert_eq!(sid(), "first");
    show(Some(plain(HERE)));
    room.desk.refresh(home);
    assert_eq!(sid(), "part");
}

#[test]
fn a_yes_to_the_turn_before_keeps_nothing_of_the_next_one() {
    let room = signed_in();
    until("an offer", || offered(&room).is_some());
    let before = room.desk.turns();
    assert_eq!(room.begin(), Begun::Yes);
    assert!(!room.desk.keep(before, room.home.path(), SITE));
    assert!(room.give_back());
    until("the end of the turn", || !room.desk.is_on());
    assert!(!room.desk.keep(before, room.home.path(), SITE));
    assert!(!kept::is_kept(room.home.path(), SITE));
}

/// A sign-out in the first seconds after a kept sign-in was put back must not bring it back.
#[test]
fn a_sign_out_soon_after_the_sign_in_was_put_back_forgets_it() {
    let room = Room::new();
    let home = room.home.path();
    let cookies = vec![cookie("sid", "first", ".example-shop.com")];
    let now = crate::browser_live::now_unix();
    assert_eq!(
        kept::keep(&room.vault, home, SITE, &cookies, true, now),
        Ok(true)
    );
    let look = Duration::from_millis(100);
    let vault = Box::new(room.vault.clone());
    let desk = Arc::new(Desk::new(room.stand.clone(), look, vault));
    room.stand.show(vec![Some(plain(HERE))]);
    *room.stand.cookies.lock().unwrap() = cookies;
    assert_eq!(desk.sign_in_for(home, &load(HERE, "tabs-1")).len(), 1);
    // Far less than the time between two ordinary looks.
    std::thread::sleep(Duration::from_millis(1000));
    room.stand.cookies.lock().unwrap().clear();
    until("no kept site", || !kept::is_kept(home, SITE));
}

#[test]
fn a_sign_in_that_was_seen_stays_seen_in_the_next_set_of_tabs() {
    let room = signed_in();
    let (home, seen) = (room.home.path(), Some("seen".to_owned()));
    let desk = next_day(&room);
    desk.keeper.memory().following = true;
    desk.follow(home, SITE.to_owned(), seen.clone());
    desk.follow(home, SITE.to_owned(), None);
    assert_eq!(desk.keeper.memory().followed[SITE], seen);
}

#[test]
fn a_tab_that_closes_during_the_look_is_no_sign_out() {
    let room = signed_in();
    until("an offer", || offered(&room).is_some());
    assert!(say(&room, true));
    until("a kept site", || kept::is_kept(room.home.path(), SITE));
    {
        let mut cookies = room.stand.cookies.lock().unwrap();
        *room.stand.then.lock().unwrap() = Some(vec![Some(plain("https://www.example.org"))]);
        cookies.clear();
    }
    until("a look", || room.stand.then.lock().unwrap().is_none());
    std::thread::sleep(Duration::from_millis(400));
    assert!(kept::is_kept(room.home.path(), SITE));
}

#[test]
fn a_yes_in_the_last_second_counts() {
    let room = signed_in();
    let desk = next_day(&room);
    let session = room.session();
    let store = crate::browser_live::open(room.home.path()).unwrap();
    let now = crate::browser_live::now_unix();
    for (yes, counts) in [(true, Some(true)), (false, Some(false))] {
        let id = format!("offer-{yes}");
        let owner = ("another-session", session.harness.as_str());
        offer::make(&store.connection, owner, (&id, SITE), now + 60).unwrap();
        let names = BTreeSet::from(["another-session".to_owned()]);
        assert!(!yes || offer::answer(&store.connection, &names, &id, true, now).unwrap());
        // Its time is over by the time the answer is read.
        assert_eq!(desk.answer_to(&session, &id, desk.turns(), now), counts);
    }
}
