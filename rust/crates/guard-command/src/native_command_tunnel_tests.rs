use super::*;

const PORT_FORWARD: &str = "command.kubernetes-operations.permission.port-forward";
const ROLLOUT_RESTART: &str = "command.kubernetes-operations.permission.rollout-restart";
const SCALE: &str = "command.kubernetes-operations.permission.scale-resources";
const DELETE: &str = "command.kubernetes-operations.permission.delete-resources";
const DRAIN: &str = "command.kubernetes-operations.permission.drain-node";
const SCHEDULING: &str = "command.kubernetes-operations.permission.node-scheduling";
const TAINT: &str = "command.kubernetes-operations.permission.taint-nodes";
const EXEC: &str = "command.kubernetes-operations.permission.exec";
const COPY: &str = "command.kubernetes-operations.permission.copy-files";
const LABEL: &str = "command.kubernetes-operations.permission.label-resources";

fn layer(controls: &[(&str, &str)]) -> serde_json::Value {
    let program = packaged_command_program().unwrap();
    let controls: Vec<_> = controls
        .iter()
        .map(|(permission, state)| {
            serde_json::json!({"target_kind": "permission", "target_id": permission, "state": state})
        })
        .collect();
    serde_json::json!([{
        "schema_version": "1.0.0", "kind": "local-admin", "catalog_digest": program.catalog_digest,
        "global_lockdown": false, "controls": controls
    }])
}

/// The user allowed the cluster operations and blocked Secret reads.
fn operations_allowed_secret_reads_blocked() -> NativeCommandControlBindingV1 {
    let secret_read = disabled_permission_layer("command.kubernetes-secrets.secret-read");
    let secret_read = secret_read[0]["controls"][0]["target_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut controls: Vec<(&str, &str)> = [
        PORT_FORWARD,
        ROLLOUT_RESTART,
        SCALE,
        DELETE,
        DRAIN,
        SCHEDULING,
        TAINT,
        EXEC,
        COPY,
        LABEL,
    ]
    .iter()
    .map(|permission| (*permission, "enabled"))
    .collect();
    controls.push((&secret_read, "disabled"));
    binding_with_layers(layer(&controls))
}

const TUNNELS: &[&str] = &[
    "kubectl port-forward svc/demo-frontend 18731:80",
    "kubectl --context demo port-forward svc/demo-frontend 18731:80",
    "kubectl --context=demo -n demo port-forward deploy/web 8080:8080",
    "kubectl -n demo port-forward pod/web-0 8080 9090:90",
    "kubectl port-forward --address 127.0.0.1 svc/web 8080:80",
    "kubectl --context demo port-forward svc/web 18731:80",
    "oc port-forward svc/web 8080:80",
    "kubectl port-forward svc/web 8080:80 &",
    "(kubectl port-forward svc/web 8080:80 &)",
    "(kubectl port-forward svc/web 8080:80 >/dev/null 2>&1 &)",
    "kubectl port-forward svc/web 8080:80 > /dev/null 2>&1 & sleep 2",
    "nohup kubectl --context demo port-forward svc/web 8080:80 > pf.log 2>&1 &",
    "kubectl -n demo port-forward svc/web 8080:80 >/dev/null 2>&1 & sleep 2; curl -s localhost:8080/health",
];

/// A redirect or a later step leaves the command unmodeled, which still
/// asks for a review; only a block is wrong for it.
fn unmodeled(command: &str) -> bool {
    command.contains('>') || command.starts_with("oc ")
}

const PAYLOAD_FREE_OPERATIONS: &[&str] = &[
    "kubectl --context demo rollout restart deploy/web",
    "kubectl -n demo rollout status deploy/web --timeout=120s",
    "kubectl --namespace demo scale deploy/web --replicas=2",
    "kubectl --context demo delete pod web-0",
    "kubectl -n demo delete -f deploy.yaml",
    "kubectl -n demo rollout restart deploy/web",
    "kubectl -n demo rollout status deploy/web --timeout=30s",
    "kubectl --context demo cordon node-1",
    "kubectl --context demo uncordon node-1",
    "kubectl --context demo drain node-1 --ignore-daemonsets",
    "kubectl --context demo taint nodes node-1 dedicated=web:NoSchedule-",
];

/// `kubectl port-forward` opens a local tunnel to a cluster workload. Its own
/// rule asks for a review, which offers Allow once and Always allow. The
/// Secret-read check could not rule the tunnel out, so a user who blocked
/// Secret reads got a block no approval could clear.
#[test]
fn a_port_forward_is_reviewed_by_default() {
    let binding = binding_with_layers(serde_json::json!([]));
    for command in TUNNELS {
        let result = evaluate(&binding, command);
        assert_eq!(
            result.minimum_action, "review",
            "{command}: {}",
            result.reason_code
        );
    }
    for command in PAYLOAD_FREE_OPERATIONS {
        let result = evaluate(&binding, command);
        assert_ne!(
            result.minimum_action, "block",
            "{command}: {}",
            result.reason_code
        );
    }
}

/// A user who allowed an operation and blocked Secret reads gets the
/// operation: none of these forms can print a Secret. `oc` has no
/// operation permission of its own, and an unmodeled form takes the floor of
/// every owner it names, so those keep a review.
#[test]
fn an_allowed_operation_is_not_blocked_as_a_possible_secret_read() {
    let binding = operations_allowed_secret_reads_blocked();
    for command in TUNNELS.iter().chain(PAYLOAD_FREE_OPERATIONS) {
        let result = evaluate(&binding, command);
        let expected = if unmodeled(command) {
            "review"
        } else {
            "allow"
        };
        assert_eq!(
            result.minimum_action, expected,
            "{command}: {}",
            result.reason_code
        );
    }
}

/// Forms that can print a Secret keep the user's block, however the cluster
/// is named.
#[test]
fn forms_that_can_print_a_secret_stay_blocked() {
    let binding = operations_allowed_secret_reads_blocked();
    for command in [
        "kubectl get secret app-token -o yaml",
        "kubectl --context demo get secret app-token -o yaml",
        "kubectl -n demo describe secrets",
        "kubectl --context demo exec web-0 -- cat /var/run/secrets/app/token",
        "kubectl --context demo cp web-0:/var/run/secrets/app/token ./token",
        "kubectl --context demo delete --raw /api/v1/namespaces/demo/secrets/app-token",
        "kubectl --context demo label secret app-token team=web -o yaml",
        "kubectl --context demo get --raw /api/v1/namespaces/demo/secrets",
        "kubectl --context demo config view --raw",
        "kubectl get secret app-token -o yaml > token.yaml &",
        "kubectl port-forward svc/web 8080:80 >/dev/null 2>&1 & kubectl get secret app-token -o yaml > token.yaml",
        "for s in a b; do kubectl get secret $s -o yaml; done > all.yaml",
        "(kubectl port-forward svc/web 8080:80 -o yaml >/dev/null 2>&1 &)",
        "sh -c 'kubectl get secret app-token -o yaml' > token.yaml &",
    ] {
        let result = evaluate(&binding, command);
        assert_eq!(
            result.minimum_action, "block",
            "{command}: {}",
            result.reason_code
        );
    }
}
