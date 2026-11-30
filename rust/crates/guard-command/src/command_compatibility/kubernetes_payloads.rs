//! `kubectl` and `oc` operations whose output cannot carry a Secret's data.
//!
//! The Secret-read capability marks every cluster command it cannot settle as
//! a possible Secret read. A tunnel, a rollout, a scale, a node change or a
//! delete prints a status line, never the objects it touches, so naming one
//! of them settles the question. Anything that could print an object body
//! keeps the uncertainty: an output format, a template, a raw API path, or a
//! verbosity level that logs response bodies.

/// Global options that pick the cluster or namespace and nothing else.
const GLOBAL_VALUE_OPTIONS: &[&str] = &[
    "--cluster",
    "--context",
    "--namespace",
    "--request-timeout",
    "-n",
];

/// `kubectl rollout` actions that report progress or history, or act on a
/// workload, without printing a Secret.
const ROLLOUT_ACTIONS: &[&str] = &["history", "pause", "restart", "resume", "status", "undo"];

/// Whether `arguments` (after `kubectl`) name an operation that cannot print
/// a Secret's data.
pub(crate) fn prints_no_secret(arguments: &[String]) -> bool {
    let mut index = 0;
    while let Some(argument) = arguments.get(index) {
        if !argument.starts_with('-') {
            break;
        }
        let (name, attached) = match argument.split_once('=') {
            Some((name, _)) => (name, true),
            None => (argument.as_str(), false),
        };
        if !GLOBAL_VALUE_OPTIONS.contains(&name) {
            return false;
        }
        index += if attached { 1 } else { 2 };
    }
    let Some(verb) = arguments.get(index) else {
        return false;
    };
    let rest = &arguments[index + 1..];
    let payload_free = match verb.as_str() {
        "cordon" | "delete" | "drain" | "port-forward" | "scale" | "taint" | "top" | "uncordon" => {
            true
        }
        "rollout" => rest.first().is_some_and(|action| {
            ROLLOUT_ACTIONS.contains(&action.as_str()) && names_one_workload(&rest[1..])
        }),
        _ => false,
    };
    payload_free && !rest.iter().any(|argument| may_print_an_object(argument))
}

/// A rollout acts on one named workload, written `TYPE/NAME` or `TYPE NAME`.
/// A bare type, or several workloads, is not a shape this reader settles.
fn names_one_workload(arguments: &[String]) -> bool {
    let mut words = Vec::new();
    let mut takes_value = false;
    for argument in arguments {
        if std::mem::take(&mut takes_value) {
            continue;
        }
        if argument.starts_with('-') {
            // A selector or file picks workloads the text does not name.
            if matches!(
                argument
                    .split_once('=')
                    .map_or(argument.as_str(), |(name, _)| name),
                "-l" | "--selector" | "-f" | "--filename" | "-R" | "--recursive"
            ) {
                return false;
            }
            takes_value = !argument.contains('=')
                && (GLOBAL_VALUE_OPTIONS.contains(&argument.as_str())
                    || matches!(argument.as_str(), "--timeout" | "--revision"));
            continue;
        }
        words.push(argument);
    }
    match words.as_slice() {
        [workload] => workload.split_once('/').is_some_and(|(kind, name)| {
            !kind.is_empty() && !name.is_empty() && !name.contains('/')
        }),
        [kind, name] => !kind.contains('/') && !name.contains('/'),
        _ => false,
    }
}

/// Only recognized status-operation options may exclude the Secret-read
/// owner. Global flags can occur after the verb, and pflag accepts bundled
/// short flags, so unknown options and bundles must retain uncertainty.
fn may_print_an_object(argument: &str) -> bool {
    if !argument.starts_with('-') {
        return false;
    }
    let name = argument.split_once('=').map_or(argument, |(name, _)| name);
    !GLOBAL_VALUE_OPTIONS.contains(&name)
        && !matches!(
            name,
            "-A" | "-R"
                | "-f"
                | "-l"
                | "--all"
                | "--all-namespaces"
                | "--recursive"
                | "--filename"
                | "--selector"
                | "--address"
                | "--pod-running-timeout"
                | "--timeout"
                | "--replicas"
                | "--current-replicas"
                | "--resource-version"
                | "--revision"
                | "--watch"
                | "--ignore-daemonsets"
                | "--delete-emptydir-data"
                | "--disable-eviction"
                | "--grace-period"
                | "--ignore-not-found"
                | "--dry-run"
                | "--wait"
                | "--force"
                | "--cascade"
        )
}

#[cfg(test)]
mod tests {
    use super::prints_no_secret;

    fn words(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn status_only_operations_print_no_secret() {
        for text in [
            "port-forward svc/web 8080:80",
            "--context demo port-forward svc/web 8080:80",
            "--context=demo -n demo port-forward --address 127.0.0.1 pod/web-0 8080",
            "--namespace demo rollout restart deploy/web",
            "rollout status deploy/web --timeout=120s",
            "rollout status deploy/web -n demo --timeout 120s",
            "rollout restart deployment web",
            "scale deploy/web --replicas=2",
            "delete pod web-0",
            "delete pod web-0 --namespace demo",
            "delete -f deploy.yaml",
            "drain node-1 --ignore-daemonsets",
            "cordon node-1",
            "taint nodes node-1 dedicated=web:NoSchedule-",
            "top pods",
        ] {
            assert!(prints_no_secret(&words(text)), "{text}");
        }
    }

    #[test]
    fn forms_that_can_print_an_object_stay_uncertain() {
        for text in [
            "get secret app-token -o yaml",
            "--context demo get secret app-token",
            "delete --raw /api/v1/namespaces/demo/secrets/app-token",
            "delete secret app-token -o yaml",
            "scale deploy/web --replicas=2 -oyaml",
            "rollout history deploy/web --revision=2 --output=yaml",
            "rollout history deploy/web --template={{.metadata}}",
            "-v=9 delete pod web-0",
            "delete pod web-0 -v=9",
            "delete pod web-0 --v=9",
            "delete pod web-0 --vmodule=request=9",
            "delete pod web-0 --vmodule request=9",
            "delete pod web-0 -Rv9",
            "delete pod web-0 -Rv=9",
            "delete pod web-0 -Av9",
            "scale deploy/web --replicas=2 -Rv9",
            "port-forward svc/web 8080:80 --kubeconfig ./config",
            "delete pod web-0 --as admin",
            "delete pod web-0 --server=https://example.invalid",
            "delete pod web-0 --token synthetic",
            "delete pod web-0 --unknown-option",
            "--kubeconfig ./config port-forward svc/web 8080:80",
            "--as admin port-forward svc/web 8080:80",
            "rollout -n demo restart deploy/web",
            "rollout",
            "rollout status deployment",
            "rollout history deployment",
            "rollout status deploy/web deploy/api",
            "rollout status deploy/",
            "exec web-0 -- env",
            "cp web-0:/tmp/a ./a",
            "label secret app-token team=web",
            "proxy --port=8001",
            "",
        ] {
            assert!(!prints_no_secret(&words(text)), "{text}");
        }
    }
}
