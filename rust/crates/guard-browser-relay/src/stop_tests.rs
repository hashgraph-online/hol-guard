//! A stop closes the open connection and refuses the next one.

use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde_json::json;

use crate::serve::{DeciderFactory, Relay, RelayConfig};
use crate::serve_tests::{browser, command, http_get, open, open_when_free, HoldOneSite};
use crate::upstream::Upstream;

#[test]
fn a_stop_mid_task_closes_the_connection_and_refuses_the_next() {
    let browser = browser();
    let stopped = Arc::new(AtomicBool::new(false));
    let asked = stopped.clone();
    let relay = Relay::bind(RelayConfig {
        upstream: Upstream::parse(&format!("http://{}", browser.address)).unwrap(),
        listen_port: 0,
        upstream_header: None,
    })
    .unwrap()
    .stopped_when(Arc::new(move || asked.load(Ordering::SeqCst)));
    let listen = relay.local_addr().to_string();
    let prefix = relay
        .endpoint()
        .strip_prefix(&format!("http://{listen}"))
        .unwrap()
        .to_owned();
    let decider: Arc<DeciderFactory> = Arc::new(|| Box::new(HoldOneSite));
    std::thread::spawn(move || relay.serve(decider));

    let page = format!("{prefix}/devtools/page/T1");
    let (mut driver, mut buf) = open(&listen, &page).expect("a running session connects");
    let reply = command(
        &mut driver,
        &mut buf,
        json!({"id": 1, "method": "Page.reload"}),
    );
    assert_eq!(reply["id"], json!(1));

    stopped.store(true, Ordering::SeqCst);
    let mut rest = Vec::new();
    // The end of the stream, or a reset: a read timeout would mean the socket is still open.
    match driver.read_to_end(&mut rest) {
        Ok(_) => {}
        Err(error) => assert!(
            !matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ),
            "{error}"
        ),
    }
    let sent = browser.methods.lock().unwrap().len();
    assert!(open(&listen, &page).is_none());
    assert!(http_get(&listen, &format!("{prefix}/json/version")).contains("403"));
    assert_eq!(browser.methods.lock().unwrap().len(), sent);

    // The relay itself still runs, so a check that no longer holds serves again.
    stopped.store(false, Ordering::SeqCst);
    open_when_free(&listen, &page);
}
