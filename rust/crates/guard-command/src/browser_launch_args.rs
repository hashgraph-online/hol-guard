//! A browser MCP server's launch arguments, read from the artifact metadata.
//!
//! The profile mode and the loopback quiet set (D10) both decide from these arguments. A flag
//! matches only as a whole argument or as the part before `=`, so `--isolated-x` is not
//! `--isolated` and `--shared` is never hidden behind a longer flag that shares its prefix.

use guard_contracts::BrowserProfileModeV1;
use serde_json::{Map, Value};

use crate::browser_first_party_drivers::first_party_browser_drivers;

/// The native fallback for launch flags that attach the server to a browser that is already
/// running, over its debugging endpoint, beyond the ones the first-party profiles list. Driver
/// CLIs accept both the kebab and the camel spelling of an option, so both are listed.
const DEBUGGING_FLAGS: [&str; 10] = [
    "--remote-debugging-port",
    "--remote-debugging-pipe",
    "--cdp-endpoint",
    "--cdp-port",
    "--ws-endpoint",
    "--wsEndpoint",
    "--browser-url",
    "--browserUrl",
    "--auto-connect",
    "--autoConnect",
];

/// The native fallback for launch flags that drive the user's own browser through a bridge
/// extension, beyond the ones the first-party profiles list.
const SHARED_FLAGS: [&str; 1] = ["--extension"];

/// The profile mode the native fallback lists give one launch flag.
pub(crate) fn fallback_profile_mode(flag: &str) -> Option<BrowserProfileModeV1> {
    if DEBUGGING_FLAGS.contains(&flag) {
        Some(BrowserProfileModeV1::RemoteDebugging)
    } else if SHARED_FLAGS.contains(&flag) {
        Some(BrowserProfileModeV1::Shared)
    } else {
        None
    }
}

/// The server's launch arguments, from every place the metadata may carry them.
pub(crate) fn launch_args<'a>(
    metadata: &'a Map<String, Value>,
) -> impl Iterator<Item = &'a str> + Clone + 'a {
    let identity_args = metadata
        .get("mcp_server_identity")
        .and_then(Value::as_object)
        .and_then(|identity| identity.get("args"))
        .and_then(Value::as_array)
        .map(Vec::as_slice);
    let direct_args = metadata
        .get("args")
        .and_then(Value::as_array)
        .map(Vec::as_slice);
    let server_args = metadata
        .get("server_args")
        .and_then(Value::as_array)
        .map(Vec::as_slice);
    // The relay records the server's launch only as `server_fingerprint.command`: the
    // executable, then its arguments. The identity above carries just a hash of them.
    let relay_args = metadata
        .get("server_fingerprint")
        .and_then(Value::as_object)
        .and_then(|fingerprint| fingerprint.get("command"))
        .and_then(Value::as_array)
        .and_then(|command| command.get(1..));
    [identity_args, direct_args, server_args, relay_args]
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(Value::as_str)
}

/// The flag an argument names: the whole argument, or the part before `=`.
pub(crate) fn flag_name(argument: &str) -> &str {
    argument.split_once('=').map_or(argument, |(flag, _)| flag)
}

/// Whether any launch argument names a remote-debugging or shared-profile flag, whatever other
/// flags beside it claim. Such a browser may be the user's real one, so it is never quiet.
pub(crate) fn debugging_or_shared_launch<'a>(arguments: impl Iterator<Item = &'a str>) -> bool {
    let drivers = first_party_browser_drivers();
    arguments.map(flag_name).any(|flag| {
        fallback_profile_mode(flag).is_some()
            || drivers.iter().any(|driver| {
                driver
                    .profile_flags
                    .remote_debugging
                    .iter()
                    .chain(&driver.profile_flags.shared)
                    .any(|listed| listed == flag)
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_debugging_and_shared_spelling_disqualifies() {
        for argument in [
            "--remote-debugging-port=9333",
            "--remote-debugging-pipe",
            "--cdp-endpoint",
            "--cdp-endpoint=localhost:9222",
            "--browserUrl=http://localhost:4000/",
            "--ws-endpoint",
            "--wsEndpoint=127.0.0.1:9333",
            "--autoConnect",
            "--auto-connect",
            "--extension",
            "--shared",
            "--no-isolated",
        ] {
            assert!(
                debugging_or_shared_launch(["--isolated", argument].into_iter()),
                "{argument}"
            );
        }
    }

    #[test]
    fn unrelated_and_prefix_only_flags_do_not_disqualify() {
        assert!(!debugging_or_shared_launch(
            ["--isolated", "--port", "3000", "--headless"].into_iter()
        ));
        assert!(!debugging_or_shared_launch(
            [
                "--shared-memory-size=2",
                "--cdp-endpointish",
                "--extensions-dir=x"
            ]
            .into_iter()
        ));
    }

    fn mode(args: &[&str]) -> BrowserProfileModeV1 {
        crate::browser_first_party_drivers::first_party_profile_mode(args.iter().copied())
    }

    #[test]
    fn an_attach_flag_no_profile_lists_reads_from_the_native_fallback() {
        for attach in [
            "--browserUrl=http://127.0.0.1:9222",
            "--browser-url=http://127.0.0.1:9222",
            "--wsEndpoint=ws://127.0.0.1:9222/devtools/browser/x",
            "--cdp-endpoint=http://localhost:9222",
            "--cdp-port=9222",
            "--autoConnect",
            "--auto-connect",
        ] {
            assert_eq!(
                mode(&[attach]),
                BrowserProfileModeV1::RemoteDebugging,
                "{attach}"
            );
        }
        assert_eq!(mode(&["--extension"]), BrowserProfileModeV1::Shared);
        // Prefixes of a fallback flag are other flags.
        assert_eq!(
            mode(&["--extensions-dir=x", "--browserUrlish"]),
            BrowserProfileModeV1::Unknown
        );
    }

    #[test]
    fn isolation_cannot_make_an_attached_browser_fresh() {
        for attach in [
            "--browserUrl=http://127.0.0.1:9222",
            "--cdp-endpoint=http://localhost:9222",
            "--remote-debugging-port=9222",
            "--ws-endpoint",
        ] {
            for args in [[attach, "--isolated"], ["--isolated-context", attach]] {
                assert_eq!(
                    mode(&args),
                    BrowserProfileModeV1::RemoteDebugging,
                    "{args:?}"
                );
            }
        }
        for shared in ["--extension", "--shared", "--no-isolated"] {
            assert_eq!(
                mode(&["--isolated", shared]),
                BrowserProfileModeV1::Shared,
                "{shared}"
            );
        }
        assert_eq!(
            mode(&["--isolated", "--user-data-dir=/tmp/p"]),
            BrowserProfileModeV1::Isolated
        );
    }

    #[test]
    fn flag_name_stops_at_the_first_equals_sign() {
        assert_eq!(flag_name("--user-data-dir=/p=q"), "--user-data-dir");
        assert_eq!(flag_name("--isolated"), "--isolated");
    }
}
