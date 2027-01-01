//! Read and run the managed Cursor client command. The legacy frozen
//! launcher uses a safe loader environment and carries the original
//! environment and working directory as data.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::{reply_to, Client, Reply, EVENT_FLAG, FROZEN_CLIENT_COMMAND, PROJECT_DIR_ENV};
use crate::bounded_hook_bridge::{read_hook_input, write_stdout, Input};
use crate::claude_hook_bridge_render::py_strip;
use crate::cursor_hook_bridge_response::unavailable_output;
use crate::cursor_hook_bridge_script::{read_client_constants, read_unlinked_client};
use crate::cursor_hook_descriptor;
use crate::hook_env_stamp::{current_environment, environment_from, DecodedEnvironment};

const ENV_PREFIX: &str = "HOL_GUARD_CURSOR_CAPTURED_";
const CWD_ENV: &str = "HOL_GUARD_CURSOR_FROZEN_CWD";
const BUDGET_ENV: &str = "HOL_GUARD_CURSOR_FROZEN_BUDGET_MS";

/// The launcher needs this before discovery, including during a rolling upgrade.
pub(crate) fn transport() -> serde_json::Value {
    use super::{
        FROZEN_BRIDGE_COMMAND, FROZEN_BRIDGE_FEATURE, FROZEN_MANAGED_COMMAND,
        FROZEN_MANAGED_FEATURE,
    };
    use serde_json::json;

    let legacy = json!([FROZEN_BRIDGE_FEATURE, FROZEN_BRIDGE_COMMAND, null]);
    json!({
        "timeout_seconds": crate::cursor_hook_script::HOOK_ENTRY_TIMEOUT_SECONDS,
        "grace_ms": 250,
        "client": FROZEN_CLIENT_COMMAND,
        "prefix": ENV_PREFIX,
        "cwd": CWD_ENV,
        "budget": BUDGET_ENV,
        "frozen": [[FROZEN_MANAGED_FEATURE, FROZEN_MANAGED_COMMAND, 3], legacy],
        "source": [legacy],
    })
}

pub(super) struct RuntimeInputs {
    pub(super) cwd: Option<PathBuf>,
    pub(super) environment: DecodedEnvironment,
    pub(super) project_dir: Option<OsString>,
}

impl RuntimeInputs {
    pub(super) fn current() -> Self {
        Self {
            cwd: None,
            environment: current_environment(),
            project_dir: std::env::var_os(PROJECT_DIR_ENV),
        }
    }

    pub(super) fn frozen() -> Option<Self> {
        let cwd = PathBuf::from(std::env::var_os(CWD_ENV)?);
        if !cwd.is_absolute() {
            return None;
        }
        Some(Self::captured(cwd, std::env::vars_os()))
    }

    fn captured(cwd: PathBuf, variables: impl IntoIterator<Item = (OsString, OsString)>) -> Self {
        let variables = variables
            .into_iter()
            .filter_map(|(name, value)| Some((captured_name(&name)?, value)));
        Self::capture(Some(cwd), variables)
    }

    fn capture(
        cwd: Option<PathBuf>,
        variables: impl IntoIterator<Item = (OsString, OsString)>,
    ) -> Self {
        let mut project_dir = None;
        let environment = environment_from(variables.into_iter().inspect(|(name, value)| {
            if project_dir.is_none() && name == PROJECT_DIR_ENV {
                project_dir = Some(value.clone());
            }
        }));
        Self {
            cwd,
            environment,
            project_dir,
        }
    }
}

/// The managed Cursor command, with configuration read from its script.
pub(super) fn client(
    python_argv: &[String],
    started: Instant,
    cwd: Option<&Path>,
) -> Option<Client> {
    let (constants, event) = match python_argv {
        [descriptor, path, flag, event]
            if descriptor == cursor_hook_descriptor::FLAG && flag == EVENT_FLAG =>
        {
            (
                cursor_hook_descriptor::read(Path::new(path))?.constants,
                event.as_str(),
            )
        }
        [_, isolated, script, flag, event]
            if (isolated == "-I" || isolated == FROZEN_CLIENT_COMMAND) && flag == EVENT_FLAG =>
        {
            let constants = match cwd {
                Some(dir) => read_unlinked_client(&dir.join(script))?,
                None => read_client_constants(Path::new(script))?,
            };
            // The legacy client searches sys.argv starting at its script path.
            let event = if script == EVENT_FLAG { flag } else { event };
            (constants, event.as_str())
        }
        _ => return None,
    };
    let budget = Duration::from_secs(constants.timeout_seconds);
    Some(Client {
        guard_home: constants.guard_home,
        home: constants.home,
        recovery_command: constants.recovery_command,
        event: py_strip(event).to_owned(),
        deadline: started.checked_add(budget)?,
    })
}

fn unavailable(event: &str) -> i32 {
    let (stdout, code) = unavailable_output(event);
    write_stdout(stdout);
    code
}

pub(crate) fn run(python_argv: &[String]) -> i32 {
    run_bridge(python_argv, false)
}

// Both frozen command names must recheck the script immediately before
// reading it, including when an older launcher already asked the resident.
pub(crate) fn run_frozen(python_argv: &[String]) -> i32 {
    run_bridge(python_argv, true)
}

fn run_bridge(python_argv: &[String], frozen: bool) -> i32 {
    let started = Instant::now();
    let event = if frozen {
        crate::cursor_hook_bridge_response::frozen_event(
            python_argv.get(3).map(String::as_str),
            python_argv.get(4).map(String::as_str),
        )
    } else {
        python_argv
            .iter()
            .position(|argument| argument == EVENT_FLAG)
            .and_then(|index| python_argv.get(index + 1))
            .map_or("", |event| py_strip(event))
    };
    let inputs = if frozen {
        if python_argv.get(1).map(String::as_str) != Some(FROZEN_CLIENT_COMMAND) {
            return unavailable(event);
        }
        let Some(inputs) = RuntimeInputs::frozen() else {
            return unavailable(event);
        };
        inputs
    } else {
        RuntimeInputs::current()
    };
    if frozen
        && !python_argv.get(2).is_some_and(|script| {
            crate::harness_adapter::accepts_frozen_cursor_script(
                Path::new(script),
                inputs.cwd.as_deref(),
            )
        })
    {
        return 3;
    }
    let Some(mut client) = client(python_argv, started, inputs.cwd.as_deref()) else {
        return unavailable(event);
    };
    if frozen {
        let budget_ms = std::env::var(BUDGET_ENV)
            .ok()
            .and_then(|raw| raw.parse::<u64>().ok());
        let Some(deadline) = budget_ms
            .filter(|budget| *budget > 0)
            .and_then(|budget| started.checked_add(Duration::from_millis(budget)))
        else {
            return unavailable(event);
        };
        client.deadline = client.deadline.min(deadline);
    }
    let raw = match read_hook_input(client.deadline) {
        Input::Read(raw) => raw,
        Input::Failed if Instant::now() >= client.deadline => return unavailable(event),
        // The client reads an empty hook and answers its unparseable input.
        Input::Failed => Vec::new(),
    };
    // Only the installed bridge carries its environment into a successor.
    let successor = (!frozen).then_some(python_argv);
    let Reply::Answered(stdout, code) = reply_to(&client, &raw, successor, &inputs);
    if frozen && !crate::cursor_hook_bridge_response::frozen_answer(&stdout, code, client.deadline)
    {
        let payload_event = super::hook_object(&raw)
            .ok()
            .and_then(|(payload, _)| super::cursor_client_event(&payload));
        return unavailable(&super::closed_event(&client, payload_event));
    }
    write_stdout(&stdout);
    code
}

// Strip the ASCII namespace while preserving the platform's original
// environment encoding, including names that are not Unicode.
#[cfg(unix)]
fn captured_name(name: &OsStr) -> Option<OsString> {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    let original = name.as_bytes().strip_prefix(ENV_PREFIX.as_bytes())?;
    (!original.is_empty()).then(|| OsString::from_vec(original.to_vec()))
}

#[cfg(all(test, unix))]
mod tests {
    use serde_json::{json, Value};

    use super::*;
    use crate::cursor_hook_bridge::{hook_object, request_for};

    #[test]
    fn frozen_launch_stamps_original_environment_and_relative_workspace() {
        use crate::cursor_hook_bridge::tests::{client_text, HOOK_ARGV};

        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let cwd = root.as_path();
        std::fs::create_dir(cwd.join("project")).unwrap();
        let script = "hol-guard-cursor-hook.py";
        std::fs::write(cwd.join(script), client_text("/g", HOOK_ARGV, "3")).unwrap();
        let argv = [
            "/bin/hol-guard",
            FROZEN_CLIENT_COMMAND,
            script,
            EVENT_FLAG,
            "beforeReadFile",
        ]
        .map(str::to_owned);
        let client = client(&argv, Instant::now(), Some(cwd)).unwrap();
        let original = [
            ("PATH", "/original/bin"),
            ("LD_PRELOAD", "/disabled/example.so"),
            ("DYLD_LIBRARY_PATH", "/original/lib"),
            (PROJECT_DIR_ENV, "project"),
        ];
        let captured =
            original.map(|(name, value)| (format!("{ENV_PREFIX}{name}").into(), value.into()));
        let inputs = RuntimeInputs::captured(
            cwd.to_path_buf(),
            captured
                .into_iter()
                .chain([(OsString::from("PATH"), OsString::from("/trusted/bin"))]),
        );
        let expected = RuntimeInputs::capture(
            Some(cwd.to_path_buf()),
            original.map(|(name, value)| (OsString::from(name), OsString::from(value))),
        );
        let raw = br#"{"hook_event_name":"beforeReadFile","file_path":"example.txt"}"#;
        let (payload, mapped) = hook_object(raw).ok().unwrap();
        let request = request_for(&client, &payload, mapped, &inputs).unwrap();
        let equivalent = request_for(&client, &payload, mapped, &expected).unwrap();
        let expected_workspace = cwd.join("project");
        assert_eq!(
            request.query,
            crate::cursor_hook_bridge::hook_query(
                &client.guard_home,
                expected_workspace.to_str(),
                client.home.as_deref()
            )
        );
        assert_eq!(request.data, equivalent.data);
        let payload: Value = serde_json::from_str(&request.data).unwrap();
        let evidence = &payload["guard_execution_environment"];
        assert_eq!(evidence["path"], "/original/bin");
        assert_eq!(
            evidence["library_search_paths"]["DYLD_LIBRARY_PATH"],
            "/original/lib"
        );
        assert!(evidence["environment_names"]
            .as_array()
            .unwrap()
            .contains(&json!("LD_PRELOAD")));
    }
}

#[cfg(windows)]
fn captured_name(name: &OsStr) -> Option<OsString> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};

    let mut units = name.encode_wide();
    if !ENV_PREFIX
        .encode_utf16()
        .all(|unit| units.next() == Some(unit))
    {
        return None;
    }
    let original: Vec<u16> = units.collect();
    (!original.is_empty()).then(|| OsString::from_wide(&original))
}
