#![cfg(unix)]

//! Settings at the front of a command line that the steps after them use.
//!
//! A cluster file named with `~` or `$HOME`, a program kept in a variable with
//! its options, and a `name=value` argument each hid an ordinary read from the
//! rules that prove it. Each is written out and judged by those same rules, so
//! a change, a secret or an untrusted file behind the same setting still asks.

use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// A cluster file that only names a server, so it is trusted where it lies.
const SELECTS: &str =
    "apiVersion: v1\nclusters:\n- cluster:\n    server: https://k8s.example\n  name: web\n";
/// One that runs a program to sign in. The fixture lies inside a checkout,
/// where an agent could have written it, so it is never trusted.
const RUNS: &str =
    "apiVersion: v1\nusers:\n- name: web\n  user:\n    exec:\n      command: ./sign-in\n";

static COUNTER: AtomicU64 = AtomicU64::new(0);

const HARNESSES: &[&str] = &["omp", "zcode", "codex", "claude-code"];

struct Fixture {
    root: PathBuf,
    home: PathBuf,
    project: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn write(path: PathBuf, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

fn fixture() -> Fixture {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-command-settings")
        .join(format!(
            "copy-of-home-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
    std::fs::create_dir_all(&root).unwrap();
    let root = std::fs::canonicalize(root).unwrap();
    let home = root.join("home");
    let project = home.join("project");
    std::fs::create_dir_all(project.join(".git")).unwrap();
    write(project.join("src/a.ts"), "export const a = 1;\n");
    write(home.join("clusters/web.yaml"), SELECTS);
    write(home.join("clusters/plugin.yaml"), RUNS);
    Fixture {
        root,
        home,
        project,
    }
}

/// The environment a hook stamps for a shell whose HOME is the declared
/// home and which inherits no CDPATH.
fn environment(f: &Fixture) -> guard_contracts::GuardExecutionEnvironmentV1 {
    guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap(),
        environment_names: Vec::new(),
        environment_digest: "0".repeat(64),
        home: f.home.to_str().map(str::to_owned),
        ..Default::default()
    }
}

/// The context a hook builds for a shell whose HOME is the declared home
/// and which inherits no CDPATH.
fn action(f: &Fixture, harness: &str, command: &str) -> String {
    evaluate_pre_tool_envelope_with_execution_context(
        harness,
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        None,
        None,
        PathContext {
            literal_words: &[],
            guard_home: None,
            home_dir: f.home.to_str(),
            cwd: f.project.to_str(),
            cdpath_unset: true,
            rustup_override_absent: false,
            go_toolchain_inert: false,
            cargo_config_inert: false,
            cargo_compiler_inert: false,
            npm_config_inert: false,
            pip_config_inert: false,
            python_environment_inert: false,
            perl_environment_inert: false,
            shell_home_matches: true,
            ripgrep_config_absent: false,
            gem_config_absent: false,
            http_config_absent: false,
            openssl_config_absent: false,
            ffreport_absent: false,
            psql_environment: Default::default(),
            creates_nothing: false,
        },
        Some(&environment(f)),
    )
    .minimum_action
}

fn each(f: &Fixture, commands: &[&str], allowed: bool) {
    for command in commands {
        for harness in HARNESSES {
            let action = action(f, harness, command);
            assert_eq!(action == "allow", allowed, "{harness}: {action}: {command}");
        }
    }
}

#[test]
fn a_cluster_file_named_from_the_home_directory_is_followed() {
    let f = fixture();
    each(
        &f,
        &[
            "export KUBECONFIG=~/clusters/web.yaml; kubectl get pods -A",
            "export KUBECONFIG=~/clusters/web.yaml && kubectl -n web get pods",
            "export KUBECONFIG=$HOME/clusters/web.yaml; kubectl get pods -A",
            "export KUBECONFIG=~/clusters/web.yaml; kubectl logs web-1 | rg '(a|b)' | tail -5",
            "export KUBECONFIG=\"$HOME/clusters/web.yaml\" && kubectl get pods -A | head -5",
            "kubectl --kubeconfig ~/clusters/web.yaml get pods -A",
        ],
        true,
    );
}

#[test]
fn a_cluster_file_setting_does_not_hide_a_change_or_an_untrusted_file() {
    let f = fixture();
    each(
        &f,
        &[
            "export KUBECONFIG=~/clusters/web.yaml; kubectl delete pod web-1",
            "export KUBECONFIG=$HOME/clusters/web.yaml; kubectl get secret web -o yaml",
            "export KUBECONFIG=$HOME/clusters/web.yaml; kubectl exec web-1 -- id",
            "kubectl --kubeconfig ~/clusters/web.yaml delete pod web-1",
            // The file runs a program from a place an agent can write.
            "export KUBECONFIG=~/clusters/plugin.yaml; kubectl get pods",
            "export KUBECONFIG=$HOME/clusters/plugin.yaml; kubectl get pods",
            "kubectl --kubeconfig ~/clusters/plugin.yaml get pods",
            // The quoted program runs another that could make the folder.
            "awk 'BEGIN{system(\"mkdir ./~\")}'; export KUBECONFIG=~/clusters/web.yaml; kubectl get pods",
            // HOME no longer names the declared home.
            "export HOME=/srv; export KUBECONFIG=$HOME/clusters/web.yaml; kubectl get pods",
            "export KUBECONFIG=~/clusters/web.yaml HOME=/srv; kubectl --kubeconfig ~/clusters/web.yaml get pods",
            // Quoted, the tilde names a folder in the project.
            "export KUBECONFIG=\"~/clusters/web.yaml\"; kubectl get pods",
            "kubectl --kubeconfig \"~/clusters/web.yaml\" get pods",
        ],
        false,
    );
    // An older shell looks for a folder named `~` where `kubectl` runs.
    write(f.project.join("sub/~/clusters/web.yaml"), RUNS);
    each(
        &f,
        &[
            "export KUBECONFIG=~/clusters/web.yaml; cd sub && kubectl get pods",
            "export KUBECONFIG=~/clusters/web.yaml; cp -R sub/. .; kubectl get pods",
        ],
        false,
    );
    // So does a working directory that already holds one.
    write(f.project.join("~/clusters/web.yaml"), RUNS);
    each(
        &f,
        &["export KUBECONFIG=~/clusters/web.yaml; kubectl get pods"],
        false,
    );
}

#[test]
fn a_program_kept_with_its_options_is_written_out() {
    let f = fixture();
    each(
        &f,
        &[
            "K=\"kubectl -n web\"; ${=K} get pods",
            "K=\"kubectl -n web\"; ${=K} get pods; ${=K} logs web-1 --tail=20 | tail -5",
            "K=\"kubectl --kubeconfig $HOME/clusters/web.yaml -n web\"; ${=K} get pods",
            "K='kubectl -n web' && ${=K} get deploy web",
            "date; K=\"kubectl -n web\"; ${=K} rollout status deploy/web",
            "K=\"kubectl -n web\"; for p in web-1 web-2; do ${=K} get pod $p; done",
        ],
        true,
    );
}

#[test]
fn a_program_kept_with_its_options_keeps_its_stops() {
    let f = fixture();
    each(
        &f,
        &[
            "K=\"kubectl -n web\"; ${=K} delete pod web-1",
            "K=\"kubectl -n web\"; ${=K} get secret web -o yaml",
            "K=\"kubectl -n web\"; ${=K} exec web-1 -- id",
            "K=\"kubectl -n web\"; ${=K} get pods; ${=K} delete pod web-1",
            "K=\"kubectl -n web delete\"; ${=K} pod web-1",
            "K=\"kubectl --kubeconfig $HOME/clusters/plugin.yaml\"; ${=K} get pods",
            "K=\"rm -rf\"; ${=K} /",
            "K=\"eval kubectl\"; ${=K} delete pod web-1",
            // The name may hold something else by the time it is used.
            "K=\"kubectl -n web\"; K=\"kubectl delete\"; ${=K} pod web-1",
            "K=\"kubectl -n web\"; read K; ${=K} get pods",
            "K=\"kubectl -n web\"; source ./env.sh; ${=K} get pods",
            "K=\"kubectl -n web\"; eval \"$X\"; ${=K} get pods",
            "K=\"kubectl -n web\"; printf -v $n %s x; ${=K} get pods",
            "false && K=\"kubectl -n web\"; ${=K} get pods",
            "K=\"kubectl -n web\"; for K in rm ls; do ${=K} web; done",
            // The status a later step reads is the setting's, not an earlier step's.
            "false; K=\"kubectl -n web\"; echo $?; ${=K} get pods",
            "false; K=\"kubectl -n web\"; echo ${?}; ${=K} get pods",
            "false; K=\"kubectl -n web\"; echo $status; ${=K} get pods",
            "false; K=\"kubectl -n web\"; echo ${pipestatus[1]}; ${=K} get pods",
            "false; K=\"kubectl -n web\"; echo ${PIPESTATUS[0]}; ${=K} get pods",
            "false; K=\"kubectl -n web\"; echo ${#pipestatus}; ${=K} get pods",
            // zsh would run a program whose own name holds the spaces.
            "K=\"kubectl -n web\"; $K get pods",
            "K=\"kubectl -n web\"; ${K} get pods",
            "K=\"kubectl -n web\"; ${=K} get pods; $K get pods",
            "K=\"kubectl --kubeconfig $HOME/clusters/web.yaml\"; $K get pods",
        ],
        false,
    );
}

#[test]
fn an_argument_shaped_like_a_setting_is_not_one() {
    let f = fixture();
    each(
        &f,
        &[
            "N=web; kubectl -n $N get events --field-selector reason=Killing",
            "N=web; kubectl -n $N get pods -o jsonpath='{.items}'",
        ],
        true,
    );
    each(
        &f,
        &[
            "N=web; kubectl -n $N delete pods --field-selector status=Failed",
            "N=web; export N=kube-system; kubectl -n $N delete pod web-1",
            "f=src/a.ts; E=export; $E f=$HOME/.ssh/id_ed25519; cat $f",
            "f=src/a.ts; export f=/etc/shadow; cat $f",
            "f=src/a.ts; declare f=/etc/shadow; cat $f",
            "f=src/a.ts; zformat -f f /etc/shadow; cat $f",
            "f=src/a.ts; for n in 1 2; do cat $f; export f=/etc/shadow; done",
        ],
        false,
    );
}
