//! Cluster commands the unmodeled floor can still read word by word.
//!
//! A redirect, a background `&` or a loop leaves a command unmodeled, and its
//! floor is then the strongest of every extension owning a program the text
//! names. An extension with one blocked permission puts that floor at a block,
//! so a user who blocked Secret reads had
//! `kubectl port-forward svc/web 8080:80 >/dev/null 2>&1 &` blocked outright,
//! with no approval left to give it, while the same tunnel in the foreground
//! ran under its own permission.
//!
//! The Secret-read owner reaches a command only through a cluster command that
//! could print a Secret. When every place the text names `kubectl` or `oc` is
//! a plain command whose words are all read here, and each one prints status
//! lines only (see `kubernetes_prints_no_secret`), it cannot. Anything this
//! reader cannot see through keeps the owner: a quote, an expansion, a glob,
//! an escape or a redirect left in that command, a program or assignment in
//! front of the cluster program, or a mention anywhere else in a command.

use super::{named_words, SHELL_PREFIXES};

const SECRET_READ_OWNER: &str = "command.kubernetes-secrets";
const CLUSTER_PROGRAMS: &[&str] = &["kubectl", "oc"];

/// Whether `extension_id` is the Secret-read owner and `bare`, the shell text
/// with its redirections blanked, runs no cluster command that could print a
/// Secret. The caller has already ruled out interpreters, sourced files and
/// programs an `xargs` or `-exec` names, whose text is not in `bare`.
pub(super) fn secret_read_out_of_reach(extension_id: &str, bare: &str) -> bool {
    if extension_id != SECRET_READ_OWNER {
        return false;
    }
    let mut cluster_commands = 0;
    for piece in bare.split([';', '&', '|', '(', ')', '{', '}', '\n']) {
        let named = named_words(piece);
        if !CLUSTER_PROGRAMS
            .iter()
            .any(|program| named.contains(*program))
        {
            continue;
        }
        if !prints_status_only(piece) {
            return false;
        }
        cluster_commands += 1;
    }
    cluster_commands > 0
}

/// One command, `kubectl ARGUMENTS` or `oc ARGUMENTS` after any shell
/// keyword, written in plain words that print no Secret.
fn prints_status_only(piece: &str) -> bool {
    if piece.contains([
        '\'', '"', '\\', '$', '`', '*', '?', '[', ']', '~', '<', '>', '#',
    ]) {
        return false;
    }
    let mut words = piece
        .split_whitespace()
        .skip_while(|word| SHELL_PREFIXES.contains(word));
    let Some(program) = words.next() else {
        return false;
    };
    if !CLUSTER_PROGRAMS.contains(&program) {
        return false;
    }
    let arguments: Vec<String> = words.map(str::to_owned).collect();
    if arguments
        .iter()
        .any(|argument| CLUSTER_PROGRAMS.contains(&argument.as_str()))
    {
        return false;
    }
    crate::command_compatibility::kubernetes_prints_no_secret(&arguments)
}

#[cfg(test)]
mod tests {
    use super::secret_read_out_of_reach;

    fn out_of_reach(bare: &str) -> bool {
        secret_read_out_of_reach("command.kubernetes-secrets", bare)
    }

    #[test]
    fn status_only_cluster_commands_are_out_of_reach() {
        for text in [
            "kubectl port-forward svc/web 8080:80  &",
            "(kubectl port-forward svc/web 8080:80   &)",
            "kubectl --context demo port-forward svc/web 8080:80   & sleep 2",
            "nohup kubectl -n demo port-forward deploy/web 8080:8080 &",
            "kubectl -n demo rollout restart deploy/web && kubectl -n demo rollout status deploy/web",
            "for n in node-1 node-2; do kubectl cordon node-1; done",
        ] {
            assert!(out_of_reach(text), "{text}");
        }
    }

    #[test]
    fn anything_that_could_print_a_secret_keeps_the_owner() {
        for text in [
            "kubectl port-forward svc/web 8080:80 & kubectl get secret app -o yaml",
            "kubectl get secret app -o yaml  &",
            "for n in a b; do kubectl get secret $n; done",
            "for n in node-1 node-2; do kubectl cordon $n; done",
            "kubectl port-forward svc/web 8080:80 -o yaml &",
            "KUBECONFIG=other kubectl port-forward svc/web 8080:80 &",
            "sh -c 'kubectl get secret app' &",
            "echo kubectl &",
            "kubectl port-forward \"svc/web\" 8080:80 &",
            "timeout 30 kubectl port-forward svc/web 8080:80 &",
            "sleep 2 &",
        ] {
            assert!(!out_of_reach(text), "{text}");
        }
        assert!(!secret_read_out_of_reach(
            "command.kubernetes-operations",
            "kubectl port-forward svc/web 8080:80 &"
        ));
    }
}
