//! `hol-guard browser relay` argument parsing and server identity (BP-T083).

use super::*;

fn words(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_owned).collect()
}

const BASE: &str = "--guard-home /guard relay --harness codex --upstream http://localhost:9222";

#[test]
fn the_relay_word_is_found_after_the_guard_home() {
    assert!(is_relay(&words("--guard-home /guard relay --help")));
    assert!(is_relay(&words("--guard-home=/guard relay")));
    assert!(!is_relay(&words("--guard-home /guard explain --driver x")));
    assert!(!is_relay(&words("--guard-home relay status")));
    assert!(!is_relay(&[]));
}

#[test]
fn a_full_launch_parses() {
    let parsed = parse(&words(&format!("{BASE} --listen-port 9333 --experimental")));
    assert_eq!(
        parsed,
        Ok(Parsed::Run(Options {
            guard_home: PathBuf::from("/guard"),
            harness: "codex",
            upstream: "http://localhost:9222".to_owned(),
            listen_port: 9333,
            workspace: None,
        }))
    );
}

#[test]
fn inline_values_parse_like_separate_ones() {
    let parsed = parse(&words(
        "--guard-home=/guard relay --harness=cursor --upstream=http://localhost:9222 --experimental",
    ));
    let Ok(Parsed::Run(options)) = parsed else {
        panic!("expected a launch, got {parsed:?}");
    };
    assert_eq!(options.harness, "cursor");
    assert_eq!(options.listen_port, 0);
}

#[test]
fn the_relay_needs_the_experimental_flag() {
    assert_eq!(
        parse(&words(BASE)),
        Err("the relay is experimental; pass --experimental".to_owned())
    );
}

#[test]
fn bad_launches_are_refused() {
    let refused = [
        "--guard-home /guard relay --harness claude-code --upstream http://localhost:9222 --experimental",
        "--guard-home /guard relay --harness codex --upstream ftp://localhost:9222 --experimental",
        "--guard-home /guard relay --harness codex --upstream http://localhost:9222 --listen-port x --experimental",
        "--guard-home /guard relay --harness codex --experimental",
        "relay --harness codex --upstream http://localhost:9222 --experimental",
        "--guard-home /guard relay --harness --upstream http://localhost:9222 --experimental",
        "--guard-home /guard relay --harness codex --upstream http://localhost:9222 --experimental --json",
    ];
    for line in refused {
        assert!(parse(&words(line)).is_err(), "{line} should be refused");
    }
}

#[test]
fn help_wins() {
    assert_eq!(
        parse(&words("--guard-home /guard relay --help")),
        Ok(Parsed::Help)
    );
    assert_eq!(parse(&words("relay -h")), Ok(Parsed::Help));
}

#[test]
fn the_server_identity_never_names_the_upstream() {
    let Ok(Parsed::Run(options)) = parse(&words(&format!("{BASE} --experimental"))) else {
        panic!("expected a launch");
    };
    let args = relay_args(&options, "/bin/hol-guard-runtime".to_owned());
    assert_eq!(args.server_name, "hol-guard-cdp-relay");
    assert_eq!(args.harness, "codex");
    assert_eq!(args.transport, "stdio");
    assert!(!args.elicitation_capable);
    assert_eq!(args.args, words("browser relay --harness codex"));
    assert!(args.args.iter().all(|arg| !arg.contains("9222")));
}
