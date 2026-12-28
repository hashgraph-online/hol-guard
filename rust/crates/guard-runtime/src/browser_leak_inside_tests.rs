use super::*;

fn inside(address: &str) -> bool {
    is_inside(&[address.parse().unwrap()])
}

#[test]
fn a_name_that_leads_into_a_private_network_is_inside() {
    for address in [
        "10.1.2.3",
        "172.20.0.4",
        "192.168.7.7",
        "100.70.1.1",
        "127.0.0.1",
        "fd00::5",
    ] {
        assert!(inside(address), "{address}");
    }
    for address in ["93.184.215.14", "2606:2800:21f::1", "198.18.0.9"] {
        assert!(!inside(address), "{address}");
    }
    // One inside answer is enough: the browser may have used it.
    let both = ["93.184.215.14", "10.1.2.3"].map(|one| one.parse().unwrap());
    assert!(is_inside(&both));
}

#[test]
fn a_page_is_judged_by_its_host() {
    assert!(answers_inside("http://10.1.2.3/wiki"));
    assert!(answers_inside("http://[fd00::5]:8080/wiki"));
    assert!(answers_inside("https://wiki.example-company.com/plan"));
    assert!(!answers_inside("https://docs.example.com/plan"));
    assert!(!answers_inside("https://93.184.215.14/"));
    assert!(!answers_inside("about:blank"));
    assert!(!answers_inside("not an address"));
}

#[test]
fn a_page_of_this_computer_is_not_one_of_the_network() {
    assert!(on_this_computer("http://localhost:5173/"));
    assert!(on_this_computer("http://127.0.0.1:8080/items"));
    assert!(!on_this_computer("http://10.1.2.3/wiki"));
    assert!(!on_this_computer("https://wiki.example-company.com/plan"));
    // A name that leads only here is this computer too, and its text still counts as private.
    assert!(on_this_computer("https://shop.example-here.com/basket"));
    assert!(answers_inside("https://shop.example-here.com/basket"));
    assert!(!on_this_computer("https://both.example-here.com/basket"));
    assert!(!on_this_computer("https://docs.example.com/plan"));
    assert!(!on_this_computer("about:blank"));
}

#[test]
fn a_busy_computer_gets_time_to_answer_and_silence_stays_unknown() {
    let started = std::time::Instant::now();
    assert!(on_this_computer("https://slow.example-here.com/basket"));
    // The wait covers a lookup that a loaded computer takes hundreds of milliseconds for.
    assert!(started.elapsed() >= Duration::from_millis(400));
    assert!(!on_this_computer("https://silent.example-here.com/basket"));
    assert!(answers_inside("https://silent.example-here.com/basket"));
}
