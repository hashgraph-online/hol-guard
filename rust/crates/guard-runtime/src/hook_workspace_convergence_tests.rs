use super::*;

#[test]
fn a_wait_is_refused_only_below_the_shortest_wait() {
    let facts = Preparation {
        acknowledged: false,
        covered_by_ack: false,
        overlay_pending: true,
    };
    let progress = Convergence {
        closed: false,
        can_wait: true,
        can_nudge: true,
        last_error: None,
        resident_failure_streak: 0,
        remaining_ms: 0,
    };
    let step = |remaining| select(&facts, &progress, remaining, false, true);
    assert!(matches!(
        step(MIN_PUBLICATION_WAIT),
        Step::Retry { wait_ms: 1 }
    ));
    assert!(matches!(
        step(MIN_PUBLICATION_WAIT - Duration::from_nanos(1)),
        Step::Refuse
    ));
}

#[test]
fn only_legacy_retries_register_before_waiting() {
    let steps = publisher_steps();
    for action in ["retry", "wait"] {
        assert_eq!(steps["actions"][action]["legacy"][0], "register");
        assert_eq!(steps["actions"][action]["registered"][0], "verify");
    }
}

#[test]
fn driver_cannot_confirm_a_missing_or_invalid_registration() {
    for receipt in [
        Value::Null,
        json!({"publisher": "invalid", "workspace": "/project"}),
    ] {
        let mut input = Vec::new();
        writeln!(
            input,
            "{}",
            json!({"remaining_ms": 5000, "binding_required": true})
        )
        .unwrap();
        writeln!(
            input,
            "{}",
            json!({
                "workspace_registration": {"receipt": receipt},
                "workspace_preparation": {
                    "acknowledged": true, "covered_by_ack": true, "overlay_pending": false
                },
                "workspace_convergence": {
                    "closed": false, "can_wait": true, "can_nudge": true,
                    "resident_failure_streak": 0, "remaining_ms": 5000
                }
            })
        )
        .unwrap();
        let mut output = Vec::new();
        let result = run_driver(input.as_slice(), &mut output);
        assert!(!String::from_utf8(output).unwrap().contains("confirm"));
        assert_eq!(result.is_ok(), receipt.is_null());
    }
}

#[test]
fn driver_frames_are_bounded_utf8() {
    let too_large = json!({"workspace": "a".repeat(MAX_FRAME as usize)});
    assert!(write_frame(&mut Vec::new(), &too_large).is_err());
    let mut line = serde_json::to_vec(&too_large).unwrap();
    line.push(b'\n');
    assert!(read_frame::<Value>(&mut line.as_slice()).is_err());
    let bad_utf8 = [b'"', 0xff, b'"', b'\n'];
    assert!(read_frame::<Value>(&mut bad_utf8.as_slice()).is_err());
    let too_long = RegistrationReceipt {
        publisher: "a".repeat(32),
        workspace: "a".repeat(guard_policy_snapshot::DIRECT_LANE_MAX_PATH_BYTES + 1),
    };
    assert!(!too_long.valid());
}

#[test]
fn driver_slices_waits_and_recovers_a_stale_workspace_registration() {
    let mut input = Vec::new();
    writeln!(
        input,
        "{}",
        json!({"remaining_ms": 25000, "binding_required": true})
    )
    .unwrap();
    let registration = |publisher: &str, component: &str| json!({"receipt": {"publisher": publisher.repeat(32), "workspace": format!("/{}", vec![component; 16].join("/"))}});
    let first = registration("a", &"a".repeat(255));
    let second = registration("b", &"文".repeat(84));
    let mut observation = json!({
        "workspace_preparation": {
            "acknowledged": false, "covered_by_ack": false, "overlay_pending": true
        },
        "workspace_convergence": {
            "closed": false, "can_wait": true, "can_nudge": true, "last_error": null,
            "resident_failure_streak": 0, "remaining_ms": 5000
        },
        "workspace_registration": first,
    });
    writeln!(input, "{observation}").unwrap();
    // The replacement publisher can already have an ACK. Its receipt
    // cannot confirm a wait issued against the previous publisher.
    observation["workspace_preparation"]["acknowledged"] = json!(true);
    observation["workspace_preparation"]["overlay_pending"] = json!(false);
    observation["workspace_registration"] = second.clone();
    writeln!(input, "{observation}").unwrap();
    observation["workspace_preparation"]["acknowledged"] = json!(false);
    observation["workspace_preparation"]["overlay_pending"] = json!(true);
    writeln!(input, "{observation}\n{observation}").unwrap();
    observation["workspace_preparation"]["acknowledged"] = json!(true);
    observation["workspace_preparation"]["overlay_pending"] = json!(false);
    writeln!(input, "{observation}\n{}", json!({"acknowledged": false})).unwrap();
    writeln!(input, "{observation}\n{}", json!({"acknowledged": true})).unwrap();

    let mut output = Vec::new();
    run_driver(input.as_slice(), &mut output).unwrap();
    let frames: Vec<Value> = output
        .split(|byte| *byte == b'\n')
        .filter(|frame| !frame.is_empty())
        .map(|frame| serde_json::from_slice(frame).unwrap())
        .collect();
    assert_eq!(
        frames,
        [
            json!({"action": "begin"}),
            json!({"action": "wait", "wait_ms": 500, "workspace_registration": first}),
            json!({"action": "begin"}),
            json!({"action": "wait", "wait_ms": 500, "workspace_registration": second}),
            json!({"action": "retry", "wait_ms": 500, "workspace_registration": second}),
            json!({"action": "confirm"}),
            json!({"action": "retry", "wait_ms": 500, "workspace_registration": second}),
            json!({"action": "confirm"}),
            json!({"outcome": "acknowledged"}),
        ]
    );
}
