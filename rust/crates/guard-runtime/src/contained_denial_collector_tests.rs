use super::*;
use crate::hook_evidence_writer_op::contained_failure::run::ContainedRun;

const RUN: &str = "0123456789abcdef0123456789abcdef";
const HOME: &str = "/Users/example";

fn message(line: &str) -> String {
    format!("Sandbox: tool(4242) {line}\nguard-run:{RUN}")
}

#[test]
fn a_tagged_denial_is_classified_without_its_path() {
    let denial = parse_message(
        &message("deny(1) file-write-create /Users/example/notes/out.txt"),
        Some(HOME),
    )
    .unwrap();
    assert_eq!(
        denial,
        Denial {
            run_id: RUN.to_owned(),
            count: 1,
            operation: "file-write",
            path: "home",
            client: None,
        }
    );
}

#[test]
fn a_repeated_denial_counts_its_repeats() {
    let denial = parse_message(&message("deny(3) file-read-data /etc/hosts"), Some(HOME)).unwrap();
    assert_eq!(
        (denial.count, denial.operation, denial.path),
        (3, "file-read", "system")
    );
}

#[test]
fn start_up_noise_and_untagged_entries_are_not_denials() {
    assert_eq!(
        parse_message(&message("deny(1) file-write-data /dev/dtracehelper"), None),
        None
    );
    assert_eq!(
        parse_message(
            "Sandbox: tool(4242) deny(1) file-write-create /tmp/out",
            None
        ),
        None
    );
    assert_eq!(
        parse_message(
            "Sandbox: tool(4242) deny(1) file-write-create /tmp/out\nguard-run:short",
            None
        ),
        None
    );
    assert_eq!(parse_message("Sandbox apply: tool[4242]", None), None);
    assert_eq!(
        parse_message(&message("deny(0) file-read-data /etc/hosts"), None),
        None
    );
}

#[test]
fn targets_fall_into_fixed_classes() {
    let class = |operation: &str, target: &str| path_class(operation, target, Some(HOME));
    assert_eq!(
        class("file-write", "/work/repo/.git/config"),
        "git-metadata"
    );
    assert_eq!(class("file-write", "/dev/tty"), "device");
    assert_eq!(class("file-write", "/private/var/folders/x/y"), "temp");
    assert_eq!(class("file-read", "/Users/example/.profile"), "home");
    assert_eq!(class("file-read", "/Users/examples/file"), "other");
    assert_eq!(class("process-exec", "/usr/sbin/tool"), "system");
    assert_eq!(class("file-read", "/srv/data"), "other");
    assert_eq!(class("file-read", "relative"), "other");
    assert_eq!(class("network", "*:443"), "network");
    assert_eq!(class("mach", "com.example.service"), "none");
}

#[test]
fn operations_fall_into_fixed_classes() {
    for (operation, class) in [
        ("file-read-metadata", "file-read"),
        ("file-write-unlink", "file-write"),
        ("file-link", "file-write"),
        ("process-exec*", "process-exec"),
        ("process-info-pidinfo", "process"),
        ("network-outbound", "network"),
        ("system-socket", "network"),
        ("mach-lookup", "mach"),
        ("ipc-posix-shm-read-data", "ipc"),
        ("sysctl-write", "sysctl"),
        ("iokit-open", "iokit"),
        ("signal", "signal"),
        ("pseudo-tty", "pty"),
        ("user-preference-read", "other"),
    ] {
        assert_eq!(operation_class(operation), class, "{operation}");
    }
}

#[test]
fn a_run_is_captured_only_when_the_stream_listened_before_it_started() {
    let mut state = State::default();
    assert_eq!(capture_in(&state, RUN, 100).source, CAPTURE_UNAVAILABLE);
    state.listening_since = Some(50);
    note_in(
        &mut state,
        Denial {
            run_id: RUN.to_owned(),
            count: 2,
            operation: "file-write",
            path: "home",
            client: None,
        },
        60,
    );
    let seen = capture_in(&state, RUN, 100);
    assert_eq!(seen.source, CAPTURE_MACOS);
    let denials = seen.denials.unwrap();
    assert_eq!(denials.count, 2);
    assert_eq!(denials.by_operation.get("file-write"), Some(&2));
    assert_eq!(denials.by_path.get("home"), Some(&2));
    // A quiet run is a real zero once the stream was listening.
    assert_eq!(
        capture_in(&state, "ffffffffffffffffffffffffffffffff", 100).denials,
        Some(Denials::default())
    );
    // A run that started before the stream listened may have lost denials.
    assert_eq!(capture_in(&state, RUN, 10).source, CAPTURE_UNAVAILABLE);
}

#[test]
fn the_oldest_run_is_dropped_when_full() {
    let mut state = State {
        listening_since: Some(50),
        ..State::default()
    };
    for index in 0..=MAX_RUNS {
        note_in(
            &mut state,
            Denial {
                run_id: format!("{index:032x}"),
                count: 1,
                operation: "other",
                path: "none",
                client: None,
            },
            1_000 + index as u64,
        );
    }
    assert_eq!(state.runs.len(), MAX_RUNS);
    assert!(!state.runs.contains_key(&format!("{:032x}", 0)));
    assert!(state.runs.contains_key(&format!("{MAX_RUNS:032x}")));
    // The dropped run saw a denial: it must not read as a quiet run.
    let dropped = capture_in(&state, &format!("{:032x}", 0), 100);
    assert_eq!(dropped.source, CAPTURE_UNAVAILABLE);
    assert_eq!(dropped.denials, None);
    // A run that starts after the drop is complete again.
    let later = 1_000 + MAX_RUNS as u64 + 1;
    assert_eq!(capture_in(&state, RUN, later).source, CAPTURE_MACOS);
}

/// The stream reader takes `log`'s header as the moment it listens, counts
/// tagged denials, and skips noise, malformed lines and over-long lines.
#[cfg(target_os = "macos")]
#[test]
fn the_stream_reader_counts_tagged_denials_from_ndjson() {
    let run = "abcdefabcdefabcdefabcdefabcdef01";
    let entry = |message: &str| {
        format!(
            "{}\n",
            serde_json::json!({"eventMessage": message, "messageType": "Error"})
        )
    };
    let mut input = String::from("Filtering the log data using a predicate\n");
    input += &entry(&format!(
        "Sandbox: tool(7) deny(1) file-write-create /private/tmp/x\nguard-run:{run}"
    ));
    input += &entry(&format!(
        "Sandbox: tool(7) deny(1) file-write-data /dev/dtracehelper\nguard-run:{run}"
    ));
    input += "{not json\n";
    input += &format!("{{\"eventMessage\": \"{}\"}}\n", "x".repeat(70 * 1024));
    input += &entry(&format!(
        "Sandbox: tool(7) deny(2) network-outbound *:443\nguard-run:{run}"
    ));
    state().lock().unwrap().starting = true;
    stream::read(std::io::Cursor::new(input.into_bytes()), None);
    let seen = capture(run, now_ms());
    assert_eq!(seen.source, CAPTURE_MACOS);
    let denials = seen.denials.unwrap();
    assert_eq!(denials.count, 3);
    assert_eq!(denials.by_operation.get("file-write"), Some(&1));
    assert_eq!(denials.by_operation.get("network"), Some(&2));
    assert_eq!(denials.by_path.get("temp"), Some(&1));
}

#[test]
fn a_network_denial_names_its_client_from_a_fixed_list() {
    let denial = parse_message(
        &message("deny(1) network-outbound 203.0.113.7:443"),
        Some(HOME),
    )
    .unwrap();
    assert_eq!(
        (denial.operation, denial.client),
        ("network", Some("other"))
    );
    let curl =
        format!("Sandbox: curl(77) deny(2) network-outbound 203.0.113.7:443\nguard-run:{RUN}");
    assert_eq!(parse_message(&curl, None).unwrap().client, Some("curl"));
}

#[test]
fn client_names_fold_to_their_family_and_never_keep_a_user_name() {
    assert_eq!(network_client("python3.12(5)"), "python");
    assert_eq!(network_client("git-remote-https(9)"), "git");
    assert_eq!(network_client("node(1)"), "node");
    assert_eq!(network_client("deploy-billing(3)"), "other");
    assert_eq!(network_client("my curl(3)"), "other");
    assert_eq!(network_client(""), "other");
}

#[test]
fn only_network_denials_are_tallied_by_client() {
    let mut state = State::default();
    let denial = |operation, client| Denial {
        run_id: RUN.to_owned(),
        count: 1,
        operation,
        path: "none",
        client,
    };
    note_in(&mut state, denial("network", Some("curl")), 0);
    note_in(&mut state, denial("network", Some("curl")), 0);
    note_in(&mut state, denial("file-read", None), 0);
    let tally = &state.runs[RUN];
    assert_eq!(tally.count, 3);
    assert_eq!(tally.network_by_client.get("curl"), Some(&2));
    assert_eq!(tally.network_by_client.len(), 1);
}

fn sink_started(started_ms: u64) -> ContainedRun {
    ContainedRun::started(
        RUN.to_owned(),
        "2026-01-01T00:00:00+00:00".to_owned(),
        "claude-code",
        "workspace",
        started_ms,
    )
}

/// The stream can begin to listen after the sink starts and before the run is
/// authorized. No sandboxed command runs in between, so the run is captured.
#[test]
fn a_run_authorized_after_the_stream_listens_is_captured() {
    let state = State {
        listening_since: Some(50),
        ..State::default()
    };
    let mut run = sink_started(10);
    assert_eq!(
        capture_in(&state, RUN, run.started_ms).source,
        CAPTURE_UNAVAILABLE
    );
    run.authorize(60);
    assert_eq!((run.started_ms, run.saved_ms), (60, 60));
    assert_eq!(
        capture_in(&state, RUN, run.started_ms).source,
        CAPTURE_MACOS
    );
    // Authorized before the stream listened: still never a lost zero.
    let mut early = sink_started(10);
    early.authorize(49);
    assert_eq!(
        capture_in(&state, RUN, early.started_ms).source,
        CAPTURE_UNAVAILABLE
    );
}

#[cfg(target_os = "macos")]
#[test]
fn a_run_waits_for_a_starting_stream_and_only_within_the_bound() {
    let starting = || {
        std::sync::Arc::new(Mutex::new(State {
            starting: true,
            ..State::default()
        }))
    };
    let state = starting();
    let stream = std::sync::Arc::clone(&state);
    let listener = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        let mut held = stream.lock().unwrap();
        held.starting = false;
        held.listening_since = Some(now_ms());
    });
    await_listening_in(&state, Duration::from_secs(30));
    assert!(state.lock().unwrap().listening_since.is_some());
    listener.join().unwrap();

    // A stream that never listens costs the bound once, not once per run.
    let state = starting();
    await_listening_in(&state, Duration::from_millis(20));
    assert!(state.lock().unwrap().waited_out);
    let again = Instant::now();
    await_listening_in(&state, Duration::from_secs(30));
    assert!(again.elapsed() < Duration::from_secs(10));

    // A stream that is not starting is not waited for.
    let stopped = Mutex::new(State::default());
    let asked = Instant::now();
    await_listening_in(&stopped, Duration::from_secs(30));
    assert!(asked.elapsed() < Duration::from_secs(10));
}
