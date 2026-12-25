//! A daemon that takes the hook and never answers: every bounded bridge gives
//! its own refusal before the agent would give up on the hook. An agent that
//! gives up first runs the call with no verdict at all.

use super::*;

/// Hold every connection open, unanswered, until the bridge hangs up.
fn stalled_daemon() -> (u16, JoinHandle<usize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let daemon = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut reader = BufReader::new(stream);
        let mut asked = 0;
        while read_request(&mut reader).is_some() {
            asked += 1;
        }
        asked
    });
    (port, daemon)
}

#[test]
fn a_stalled_daemon_stops_the_call_for_every_tool() {
    let answers: Vec<_> = NATIVE_HARNESSES
        .map(|harness| {
            std::thread::spawn(move || {
                let (port, daemon) = stalled_daemon();
                let label = format!("bounded-stalled-{harness}");
                let home = home_with_endpoint(&label, "127.0.0.1", port, true);
                let started = Instant::now();
                let route = route_hook(
                    &bridge_config(&home, harness),
                    PRE_TOOL,
                    started + Duration::from_secs(2),
                );
                (harness, route, started.elapsed(), daemon.join().unwrap())
            })
        })
        .into_iter()
        .map(|run| run.join().unwrap())
        .collect();
    for (harness, route, took, asked) in answers {
        assert_eq!(asked, 1, "{harness} never reached the daemon");
        assert_eq!(route, failed("PreToolUse"), "{harness}");
        assert!(took < Duration::from_secs(5), "{harness} waited {took:?}");
        assert!(event_pauses_when_unavailable("PreToolUse"));
        let (stdout, exit_code) = failure_output(harness, "PreToolUse", false);
        assert!(
            exit_code == 2 || stdout.contains("deny") || stdout.contains("block"),
            "{harness} does not stop the call: {exit_code} {stdout}"
        );
    }
}
