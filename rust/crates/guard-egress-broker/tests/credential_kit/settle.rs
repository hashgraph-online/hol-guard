//! How a release on the credential route is settled.

use super::*;

/// An Allow once answer for every held effect that records how each release
/// was settled.
#[derive(Debug, Default)]
struct OnceSettled(Mutex<Vec<bool>>);

impl EffectRelease for OnceSettled {
    fn release(&self, _effect: &HeldEffect) -> Release {
        Release::Once
    }

    fn ask(&self, _effect: &HeldEffect) {}

    fn settled(&self, _effect: &HeldEffect, sent: bool) {
        self.0.lock().unwrap().push(sent);
    }
}

#[test]
fn a_request_an_allow_once_answer_releases_is_settled_once_it_is_sent() {
    let releaser = Arc::new(OnceSettled::default());
    let lending = remote_with(true, Some(releaser.clone()));
    let (status, _, _) = lending.send(
        GIT,
        format!("POST /example-org/private/settings HTTP/1.1\r\nHost: {GIT}\r\nContent-Length: 0\r\n\r\n")
            .as_bytes(),
    );
    assert_eq!(status, 200);
    assert_eq!(*releaser.0.lock().unwrap(), vec![true]);
}
