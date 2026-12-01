//! A long relayed session and the relay's added latency per forwarded command (BP-T084).
//!
//! The soak runs in every test run: thousands of commands through one connection, a share of them
//! held, with every reply matched to its command and every held command kept from the browser.
//!
//! The latency check compares round trips through the relay with round trips straight to the same
//! fake browser. It is timing-sensitive, so it is ignored by default; run it in release mode for
//! evidence:
//! `cargo test -p guard-browser-relay --release -- --ignored relay_overhead --nocapture`.

use std::net::TcpStream;
use std::time::{Duration, Instant};

use serde_json::json;

use crate::serve_tests::{browser, command, open, relay};

const SOAK_COMMANDS: u64 = 3_000;
const HELD_EVERY: u64 = 10;
const LATENCY_SAMPLES: usize = 5_000;
const OVERHEAD_BUDGET: Duration = Duration::from_millis(1);

fn soak_command(id: u64) -> serde_json::Value {
    if id % HELD_EVERY == 0 {
        return json!({"id": id, "method": "Page.navigate", "params": {"url": "https://bank.example.com/"}});
    }
    match id % 3 {
        0 => {
            json!({"id": id, "method": "Page.navigate", "params": {"url": "https://docs.example.com/"}})
        }
        1 => json!({"id": id, "method": "Page.captureScreenshot"}),
        _ => json!({"id": id, "method": "Runtime.evaluate", "params": {"expression": "1 + 1"}}),
    }
}

#[test]
fn a_long_session_answers_every_command_and_never_forwards_a_held_one() {
    let browser = browser();
    let (listen, prefix) = relay(&browser);
    let (mut driver, mut buf) = open(&listen, &format!("{prefix}/devtools/page/P1")).unwrap();
    let mut held = 0;
    for id in 1..=SOAK_COMMANDS {
        let reply = command(&mut driver, &mut buf, soak_command(id));
        assert_eq!(reply["id"], id);
        if id % HELD_EVERY == 0 {
            held += 1;
            assert!(reply["error"]["message"]
                .as_str()
                .unwrap()
                .starts_with("Held by HOL Guard"));
        } else {
            assert_eq!(reply["result"], json!({}), "{id}");
        }
    }
    let forwarded = browser.methods.lock().unwrap().len() as u64;
    assert_eq!(forwarded, SOAK_COMMANDS - held);
    // The driver's read buffer never carries more than the reply it is reading.
    assert!(buf.len() < 4096, "{} bytes left over", buf.len());
}

fn round_trips(stream: &mut TcpStream, buf: &mut Vec<u8>, samples: usize) -> Vec<Duration> {
    (1..=samples as u64)
        .map(|id| {
            let started = Instant::now();
            let text =
                json!({"id": id, "method": "Runtime.evaluate", "params": {"expression": "1"}});
            assert_eq!(command(stream, buf, text)["id"], id);
            started.elapsed()
        })
        .collect()
}

fn p95(mut samples: Vec<Duration>) -> Duration {
    samples.sort_unstable();
    samples[samples.len() * 95 / 100]
}

#[test]
#[ignore = "timing evidence; run in release mode"]
fn relay_overhead_per_forwarded_command_is_under_a_millisecond_at_p95() {
    let browser = browser();
    let (mut direct, mut direct_buf) = open(&browser.address, "/devtools/page/P1").unwrap();
    let (listen, prefix) = relay(&browser);
    let (mut relayed, mut relayed_buf) =
        open(&listen, &format!("{prefix}/devtools/page/P1")).unwrap();
    // Warm both paths before measuring.
    round_trips(&mut direct, &mut direct_buf, 200);
    round_trips(&mut relayed, &mut relayed_buf, 200);
    let straight = p95(round_trips(&mut direct, &mut direct_buf, LATENCY_SAMPLES));
    let through = p95(round_trips(&mut relayed, &mut relayed_buf, LATENCY_SAMPLES));
    let overhead = through.saturating_sub(straight);
    println!("p95 straight {straight:?}, through the relay {through:?}, overhead {overhead:?}");
    assert!(overhead < OVERHEAD_BUDGET, "overhead {overhead:?}");
}
