//! A resident on a real socket that is slow to prove itself, or silent after it read the request.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use sha2::{Digest, Sha256};

use super::*;

const TOKEN: [u8; crate::AUTH_TOKEN_BYTES] = [7; crate::AUTH_TOKEN_BYTES];
const BUDGET: Duration = Duration::from_secs(4);

/// What the resident does with one connection.
#[derive(Clone, Copy)]
enum Turn {
    /// Leaves it open and says nothing.
    Stall,
    /// Closes it before proving itself.
    Close,
    /// Reads the request and closes without an answer.
    Lose,
    Answer,
}

/// A resident of this process that takes its connections as `turns` says, then answers. The count
/// is how many requests it read.
fn resident(turns: &'static [Turn]) -> (impl Fn() -> Option<Resident>, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap().to_string();
    let read = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&read);
    std::thread::spawn(move || {
        let mut open = Vec::new();
        for turn in turns.iter().copied().chain(std::iter::repeat(Turn::Answer)) {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            match turn {
                Turn::Stall => open.push(stream),
                Turn::Close => drop(stream),
                Turn::Lose | Turn::Answer => {
                    if let Some(id) = request_id(&mut stream) {
                        count.fetch_add(1, Ordering::SeqCst);
                        if matches!(turn, Turn::Answer) {
                            answer(&mut stream, &id);
                        }
                    }
                }
            }
        }
    });
    let process_id = std::process::id();
    let marker = crate::resident_state::process_start_marker(process_id).unwrap();
    let find = move || {
        let state = json!({
            "schema": "test", "generation": 1, "process_id": process_id,
            "process_start_marker": marker, "owner_process_id": process_id,
            "owner_process_start_marker": marker, "runtime_sha256": "",
            "transport": "loopback", "endpoint": endpoint, "token_hex": "",
            "created_ms": 0, "state_mac": "",
        });
        Some(Resident {
            state: serde_json::from_value(state).unwrap(),
            token: Zeroizing::new(TOKEN.to_vec()),
            durable_digest: None,
        })
    };
    (find, read)
}

fn request_id(stream: &mut TcpStream) -> Option<[u8; crate::FRAME_REQUEST_ID_BYTES]> {
    let mut nonce = [0; crate::AUTH_NONCE_BYTES];
    stream.read_exact(&mut nonce).ok()?;
    let proof = crate::hmac_sha256(&TOKEN, crate::SERVER_PROOF_LABEL, &nonce);
    stream.write_all(&proof).ok()?;
    let mut head = [0; crate::AUTH_PROOF_BYTES + crate::FRAME_HEADER_BYTES];
    stream.read_exact(&mut head).ok()?;
    let length = u32::from_be_bytes(head[head.len() - 4..].try_into().unwrap());
    stream.read_exact(&mut vec![0; length as usize]).ok()?;
    let start = crate::AUTH_PROOF_BYTES + 4;
    head[start..start + crate::FRAME_REQUEST_ID_BYTES]
        .try_into()
        .ok()
}

fn answer(stream: &mut TcpStream, id: &[u8]) {
    let body = b"{}";
    let mut frame = crate::RESPONSE_MAGIC.to_vec();
    frame.extend_from_slice(id);
    frame.extend_from_slice(&Sha256::digest(body));
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(body);
    let _ = stream.write_all(&frame);
}

#[test]
fn a_resident_slow_to_prove_itself_still_gets_the_request_once() {
    for turns in [&[Turn::Stall, Turn::Close][..], &[Turn::Close], &[]] {
        for kept in [true, false] {
            let (find, read) = resident(turns);
            let kept = kept.then(&find).flatten();
            let (asked, output) = delivered(kept, b"{}", Instant::now() + BUDGET, find);
            assert_eq!(output.as_deref(), Some(&b"{}"[..]));
            assert!(asked.is_some());
            assert_eq!(read.load(Ordering::SeqCst), 1);
        }
    }
}

#[test]
fn a_resident_that_read_the_request_is_never_asked_again() {
    for turns in [&[Turn::Lose][..], &[Turn::Close, Turn::Lose]] {
        for kept in [true, false] {
            let (find, read) = resident(turns);
            let kept = kept.then(&find).flatten();
            let (asked, output) = delivered(kept, b"{}", Instant::now() + BUDGET, find);
            assert_eq!(output, None);
            assert!(asked.is_some());
            assert_eq!(read.load(Ordering::SeqCst), 1);
        }
    }
}

#[test]
fn a_resident_that_never_proves_itself_ends_the_call_in_time() {
    static SILENT: [Turn; 64] = [Turn::Stall; 64];
    let (find, read) = resident(&SILENT);
    let started = Instant::now();
    let (_, output) = delivered(None, b"{}", started + Duration::from_secs(1), find);
    assert_eq!(output, None);
    assert_eq!(read.load(Ordering::SeqCst), 0);
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[test]
fn without_a_resident_the_call_does_not_wait() {
    let started = Instant::now();
    let (asked, output) = delivered(None, b"{}", started + Duration::from_secs(60), || None);
    assert!(asked.is_none() && output.is_none());
    assert!(started.elapsed() < Duration::from_secs(10));
}

/// The first try may use up its whole time on a busy machine.
#[test]
fn a_load_with_one_slow_answer_is_asked_about_again() {
    assert!(leak::LOAD_TIMEOUT >= DECIDE_TIMEOUT * 2);
}

#[test]
fn a_resident_replaced_while_the_first_load_waits_cannot_let_it_go_on() {
    for replaced in [true, false] {
        let (find, read) = resident(&[]);
        let mut before = find();
        if replaced {
            // The resident found first is gone before it can be asked.
            before.as_mut().unwrap().state.process_start_marker = "gone".to_owned();
        }
        let mut kept = None;
        let asked = leak::known(&mut kept, || before).unwrap();
        let answer = leak::until_answered(Instant::now() + BUDGET, asked, |deadline| {
            let (resident, output) = delivered(kept.take(), b"{}", deadline, &find);
            kept = resident;
            (output.map(|_| false), kept.as_ref().map(leak::process))
        });
        assert_eq!(answer, (!replaced).then_some(false));
        assert_eq!(read.load(Ordering::SeqCst), 1);
    }
}
