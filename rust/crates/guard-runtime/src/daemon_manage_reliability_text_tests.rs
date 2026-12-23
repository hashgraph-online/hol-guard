use super::*;

#[test]
fn raw_frame_ceiling_includes_newline_and_never_discards_text() {
    let mut raw = json!({"failed_launches":{"status":"ok","by_code":{},"total":645}});
    let labels = raw["failed_launches"]["by_code"].as_object_mut().unwrap();
    for i in 0..645 {
        labels.insert(format!("sample{i:04}{}", "x".repeat(86)), json!(1));
    }
    let current = serde_json::to_vec(&raw).unwrap().len();
    assert!(current < RAW_LIMIT - 7);
    for frame in [RAW_LIMIT - 1, RAW_LIMIT, RAW_LIMIT + 1] {
        raw["fill"] = json!("x".repeat(frame - current - 11));
        assert_eq!(serde_json::to_vec(&raw).unwrap().len() + 1, frame);
        let rendered = answer(&raw);
        if frame > RAW_LIMIT {
            assert!(rendered.is_null());
        } else {
            let encoded = serde_json::to_vec(&rendered).unwrap();
            assert!(encoded.len() > RAW_LIMIT);
            assert!(encoded.len() < TEXT_LIMIT);
            assert_eq!(
                rendered["text"]
                    .as_str()
                    .unwrap()
                    .matches("  sample")
                    .count(),
                645
            );
        }
    }
}

#[test]
fn unchanged_raw_and_complete_native_text() {
    let raw = json!({
        "window":{"days":90},
        "journal":{"status":"ok","lifecycle_oldest_ns":1794873600000000000_u64},
        "daemon_exits":{"total":2,"by_cause":{"exiting:sample":2}},
        "ready_per_day":{"2026-11-17":1,"2026-11-18":2},
        "failed_launches":{"status":"log_unreadable","total":1,"by_code":{"sample":1}},
        "crash_reports":{"status":"incomplete","total":1,"by_origin":{"desktop":1},"by_stack":{"other":1}},
        "repairs":{"total":1},
        "recovery_requests":{"total":1,"by_reason":{"sample":1}},
        "orphaned_daemons":{"status":"known","pids":[41,99]}
    });
    assert_eq!(format_if_requested(&Map::new(), raw.clone()), raw);
    let expected = concat!(
        "Guard daemon reliability, last 90 days\n\n",
        "Daemon exits: 2\n  exiting:sample  2\n",
        "Daemon starts: 3\n  2026-11-17  1\n  2026-11-18  2\n",
        "Failed launches: 1 (a failure log could not be read safely; counts are partial)\n  sample  1\n",
        "Crash reports: 1 (incomplete, partial)\n  by origin: desktop 1\n  by stack: other 1\n",
        "Repairs run: 1\nRecovery requests: 1\n  sample  1\n",
        "Daemons besides the published one: 41, 99\n\n",
        "Journal: ok; lifecycle records from 2026-11-17, recovery records from none\n",
    );
    assert_eq!(answer(&raw), json!({"schema": SCHEMA, "text": expected}));
}

#[test]
fn preserves_cpython_midnight_rounding_and_none() {
    assert_eq!(day(&json!(0)), "none");
    assert_eq!(day(&json!(86_400_000_000_000_u64 - 499)), "1970-01-02");
    assert_eq!(day(&json!(86_400_000_000_000_u64 - 500)), "1970-01-01");
    assert_eq!(
        day(&json!(1_794_873_600_000_000_000_u64 - 596)),
        "2026-11-17"
    );
    assert_eq!(
        day(&json!(1_794_873_600_000_000_000_u64 - 597)),
        "2026-11-16"
    );
}
