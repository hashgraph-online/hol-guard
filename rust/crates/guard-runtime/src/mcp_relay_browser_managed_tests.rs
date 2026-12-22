use std::path::PathBuf;

use serde_json::json;

use super::*;
use crate::mcp_relay_args::parse;

fn strings(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_owned()).collect()
}

fn server_args(extra: &[&str]) -> RelayArgs {
    let mut argv = strings(&[
        "python",
        "guard",
        "codex-mcp-proxy",
        "--guard-home=/guard/home",
        "--server-name=browser",
        "--config-path=/project/config.toml",
        "--command=chrome-devtools-mcp",
    ]);
    argv.extend(extra.iter().map(|arg| format!("--arg={arg}")));
    parse(&argv).unwrap()
}

fn launch_for(args: &RelayArgs) -> Launch {
    let mut argv = vec!["/opt/drivers/chrome-devtools-mcp".to_owned()];
    argv.extend(args.args.iter().cloned());
    Launch {
        argv,
        launch_env: BTreeMap::new(),
        child_env: BTreeMap::new(),
        identity: json!({"configured": "identity"}),
        cwd: PathBuf::from("/project"),
    }
}

fn environment(switch: Option<&str>) -> BTreeMap<String, String> {
    let mut env = BTreeMap::from([("PATH".to_owned(), "/usr/bin:/bin".to_owned())]);
    if let Some(switch) = switch {
        env.insert(BROWSER_RELAY_ENV.to_owned(), switch.to_owned());
    }
    env
}

#[test]
fn only_the_word_managed_turns_the_mode_on() {
    assert!(managed_from(Some("managed")));
    for value in [
        None,
        Some(""),
        Some("on"),
        Some("1"),
        Some("manage"),
        Some("MANAGED"),
        Some(" managed "),
    ] {
        assert!(!managed_from(value), "{value:?}");
    }
}

#[test]
fn the_endpoint_flag_is_found_inline_or_as_the_next_argument() {
    assert_eq!(
        endpoint_arg(&strings(&[
            "--isolated",
            "--cdp-endpoint=http://localhost:9222"
        ]))
        .unwrap(),
        Some(EndpointArg {
            index: 1,
            prefix: "--cdp-endpoint=".to_owned(),
            upstream: "http://localhost:9222".to_owned(),
        })
    );
    assert_eq!(
        endpoint_arg(&strings(&["--cdp-endpoint", "http://localhost:9222"])).unwrap(),
        Some(EndpointArg {
            index: 1,
            prefix: String::new(),
            upstream: "http://localhost:9222".to_owned(),
        })
    );
    assert_eq!(
        endpoint_arg(&strings(&["--headless", "--isolated"])),
        Ok(None)
    );
    // A longer flag that shares a prefix is not an endpoint flag.
    assert_eq!(endpoint_arg(&strings(&["--cdp-endpointish=x"])), Ok(None));
}

#[test]
fn an_endpoint_the_relay_cannot_stand_in_for_refuses_the_launch() {
    for args in [
        vec![
            "--cdp-endpoint=http://localhost:9222",
            "--wsEndpoint=ws://localhost:9222/devtools/browser/a",
        ],
        vec!["--remote-debugging-port=9222"],
        vec!["--autoConnect"],
        vec!["--cdp-endpoint"],
        // A browser URL's discovery drops the relay's capability path.
        vec!["--browserUrl=http://localhost:9222"],
        vec!["--browser-url", "http://localhost:9222"],
        vec!["-u", "http://localhost:9222"],
        // The relay cannot carry connection headers to the browser.
        vec![
            "--wsEndpoint=ws://localhost:9222/devtools/browser/a",
            "--wsHeaders={\"Authorization\":\"Bearer example\"}",
        ],
        vec![
            "--ws-headers",
            "{}",
            "--wsEndpoint=ws://localhost:9222/devtools/browser/a",
        ],
        vec![
            "--cdp-endpoint=http://localhost:9222",
            "--cdp-header",
            "Authorization: Bearer example",
        ],
    ] {
        assert!(endpoint_arg(&strings(&args)).is_err(), "{args:?}");
    }
}

#[test]
fn a_socket_endpoint_keeps_its_browser_path_under_the_relay() {
    let relay = "http://localhost:4100/cap";
    let http = Upstream::parse("http://localhost:9222").unwrap();
    assert_eq!(relay_value(relay, &http), relay);
    let socket = Upstream::parse("ws://localhost:9222/devtools/browser/abc").unwrap();
    assert_eq!(
        relay_value(relay, &socket),
        "ws://localhost:4100/cap/devtools/browser/abc"
    );
}

#[test]
fn without_the_switch_or_an_endpoint_the_launch_is_unchanged() {
    let attached = server_args(&["--cdp-endpoint=http://localhost:9222"]);
    for (args, switch) in [
        (&attached, None),
        (&attached, Some("off")),
        (&server_args(&["--headless"]), Some("managed")),
    ] {
        let mut launch = launch_for(args);
        let before = launch.clone();
        let managed = manage(
            args,
            &mut launch,
            &environment(switch),
            Path::new("/project"),
        )
        .unwrap();
        assert_eq!(managed.coverage, Coverage::None);
        assert_eq!(launch, before);
    }
}

const RELAY: &str = "http://localhost:4100/cap";

#[test]
fn managed_mode_points_the_driver_at_the_relay_it_starts() {
    let args = server_args(&["--isolated", "--cdp-endpoint", "http://localhost:9222"]);
    let mut launch = launch_for(&args);
    let before = launch.clone();
    let mut started = None;
    let managed = manage_with(
        &args,
        &mut launch,
        &environment(Some("managed")),
        |options, upstream| {
            started = Some((options, upstream));
            Ok(RELAY.to_owned())
        },
    )
    .unwrap();
    assert!(managed);
    assert_eq!(launch.argv[..3], before.argv[..3]);
    assert_eq!(launch.argv[3], RELAY);
    let (options, upstream) = started.expect("the relay was started");
    assert_eq!(upstream, Upstream::parse("http://localhost:9222").unwrap());
    assert_eq!(options.harness, "codex");
    assert_eq!(options.guard_home, args.guard_home);
    assert_eq!(options.workspace, args.workspace);
    // The server keeps its configured identity and arguments.
    assert_eq!(launch.identity, before.identity);
    assert_eq!(args.args[2], "http://localhost:9222");
}

#[test]
fn an_inline_socket_endpoint_keeps_its_flag_and_browser_path() {
    let args = server_args(&["--wsEndpoint=ws://localhost:9222/devtools/browser/abc"]);
    let mut launch = launch_for(&args);
    manage_with(&args, &mut launch, &environment(Some("managed")), |_, _| {
        Ok(RELAY.to_owned())
    })
    .unwrap();
    assert_eq!(
        launch.argv[1],
        "--wsEndpoint=ws://localhost:4100/cap/devtools/browser/abc"
    );
}

#[test]
fn a_relay_that_cannot_start_refuses_the_launch() {
    let args = server_args(&["--cdp-endpoint=http://localhost:9222"]);
    let mut launch = launch_for(&args);
    let before = launch.clone();
    let refused = manage_with(&args, &mut launch, &environment(Some("managed")), |_, _| {
        Err("cannot listen".to_owned())
    });
    assert_eq!(refused, Err("cannot listen".to_owned()));
    assert_eq!(launch, before);
}

#[test]
fn managed_mode_refuses_what_it_cannot_relay() {
    let secure = server_args(&["--cdp-endpoint=https://localhost:9222"]);
    let mut other = server_args(&["--cdp-endpoint=http://localhost:9222"]);
    other.harness = "claude-code";
    for args in [&secure, &other] {
        let mut launch = launch_for(args);
        let before = launch.clone();
        let refused = manage(
            args,
            &mut launch,
            &environment(Some("managed")),
            Path::new("/project"),
        );
        assert!(refused.is_err());
        assert_eq!(launch, before);
    }
}

fn connected(driver: &Driver) -> RelayArgs {
    let mut args = server_args(&[]);
    args.command = "npx".to_owned();
    args.args = driver.args();
    args
}

#[test]
fn only_the_exact_connected_entry_gets_a_started_browser() {
    for driver in &DRIVERS {
        let entry = driver.args();
        for command in ["npx", "/opt/node/bin/npx", r"C:\node\npx.cmd"] {
            let found = started_driver(command, &entry).expect("the connected entry");
            assert_eq!(found.id, driver.id);
        }
        assert!(started_driver("node", &entry).is_none());
        let mut extra = entry.clone();
        extra.push("--headless".to_owned());
        assert!(started_driver("npx", &extra).is_none());
        // Without its own profile the browser may be the person's.
        assert!(started_driver("npx", &entry[..entry.len() - 1]).is_none());
        let floating: Vec<String> = entry
            .iter()
            .map(|word| word.replace(driver.version(), "latest"))
            .collect();
        assert!(started_driver("npx", &floating).is_none());
    }
}

#[test]
fn each_driver_is_pointed_at_the_relay_after_its_own_arguments() {
    for (driver, flag, address) in [
        (&DRIVERS[0], "--cdp-endpoint", RELAY.to_owned()),
        (
            &DRIVERS[1],
            "--wsEndpoint",
            "ws://localhost:4100/cap/devtools/browser/guard-started".to_owned(),
        ),
    ] {
        let args = connected(driver);
        let mut launch = launch_for(&args);
        let before = launch.clone();
        assert!(start_for_driver(driver, &args, &mut launch, |options| {
            assert_eq!(options.harness, "codex");
            Ok(RELAY.to_owned())
        }));
        let configured = before.argv.len();
        assert_eq!(launch.argv[..configured], before.argv);
        assert_eq!(launch.argv[configured..], [flag.to_owned(), address]);
        assert_eq!(launch.identity, before.identity);
    }
}

#[test]
fn a_throwaway_browser_falls_back_to_the_driver_when_the_relay_cannot_start() {
    let args = connected(&DRIVERS[0]);
    let mut launch = launch_for(&args);
    let before = launch.clone();
    let failed = |_| Err("Google Chrome is not installed".to_owned());
    assert!(!start_for_driver(&DRIVERS[0], &args, &mut launch, failed));
    assert_eq!(launch, before);
    let mut elsewhere = connected(&DRIVERS[0]);
    elsewhere.harness = "claude-code";
    let unused = |_| -> Result<String, String> { panic!("no relay for this agent") };
    assert!(!start_for_driver(
        &DRIVERS[0],
        &elsewhere,
        &mut launch,
        unused
    ));
    assert_eq!(launch, before);
}

#[test]
fn off_leaves_a_connected_driver_as_it_was() {
    for value in ["off", "OFF", " off "] {
        let args = connected(&DRIVERS[0]);
        let mut launch = launch_for(&args);
        let before = launch.clone();
        let managed = manage(
            &args,
            &mut launch,
            &environment(Some(value)),
            Path::new("/project"),
        )
        .unwrap();
        assert_eq!(managed.coverage, Coverage::None);
        assert_eq!(launch, before);
    }
    for value in [None, Some(""), Some("managed"), Some("no")] {
        assert!(!turned_off(value), "{value:?}");
    }
}
