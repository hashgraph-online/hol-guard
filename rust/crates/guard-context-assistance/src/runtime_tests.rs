use super::*;
use guard_cigar_native::{CORE_VERSION, WORKER_PROTOCOL};

#[cfg(unix)]
#[test]
fn idle_heartbeat_survives_a_scheduling_pause_but_rejects_a_bad_reply() {
    use std::fs;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::sync::mpsc;

    let root = std::env::temp_dir().join(format!("guard-health-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let bridge = root.join("bridge");
    // The first idle reply crosses the foreground probe deadline. The second
    // must still close this generation even though the transport is healthy.
    let response = |id, result: Value| json!({"schema":"guard-cigar-bridge.v1", "id":id, "ok":true, "result":result});
    fs::write(&bridge, format!(
        "#!/bin/sh\nread -r req\necho '{}'\nread -r req\n/bin/sleep 0.2\necho '{}'\nread -r req\necho '{}'\nread -r req\n",
        response(1, doctor()), response(2, json!({"running":true})), response(3, json!({"running":false}))
    )).unwrap();
    fs::set_permissions(&bridge, fs::Permissions::from_mode(0o700)).unwrap();
    let runtime =
        VerifiedRuntime::start_builtin(bridge, root.clone(), Arc::new(AtomicBool::new(false)));
    fs::remove_dir_all(root).unwrap();
    let (tx, rx) = mpsc::channel();
    let actor = crate::RuntimeActor::start_with_maintenance(runtime.unwrap(), (), move |_, _| {
        tx.send(()).unwrap();
        Ok(())
    })
    .unwrap();
    assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(()));
    assert_eq!(
        rx.recv_timeout(Duration::from_secs(5)),
        Err(mpsc::RecvTimeoutError::Disconnected)
    );
    assert!(!actor.is_active());
}

fn doctor() -> Value {
    json!({"capabilities": {
        "schema": "cigar.local-worker-capabilities.v1", "core_version": CORE_VERSION,
        "protocol": WORKER_PROTOCOL, "execution": "isolated-process-serialized",
        "authority": "trusted-host", "requires_hol_services": false,
        "max_frame_bytes": 33554432, "max_response_bytes": 67108864,
        "features": ["context_graph.v1", "context_views.v1", "snapshot_integrity.v1", "source_replace.v1", "selection_explanation.v1"]
    }, "compile_verified": true, "rendered_tokens": 24})
}

#[test]
fn doctor_requires_exact_protocol_features_and_actual_compile() {
    assert_eq!(verify_doctor(&doctor()).unwrap().len(), 5);
    for (key, value) in [
        ("core_version", json!("0.14.0")),
        ("protocol", json!("cigar.context-worker.v2")),
        ("features", json!(["context_graph.v1"])),
        ("max_frame_bytes", json!(1)),
        ("requires_hol_services", json!(true)),
    ] {
        let mut report = doctor();
        report["capabilities"][key] = value;
        assert_eq!(verify_doctor(&report), Err(RuntimeError::HandshakeFailed));
    }
    for (key, value) in [
        ("compile_verified", json!(false)),
        ("rendered_tokens", json!(257)),
        ("rendered_tokens", json!(0)),
    ] {
        let mut report = doctor();
        report[key] = value;
        assert_eq!(verify_doctor(&report), Err(RuntimeError::HandshakeFailed));
    }
}
