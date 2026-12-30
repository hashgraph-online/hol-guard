//! Launch argument dispatch for the bounded hook bridge.

use std::time::Instant;

use super::{
    config_argument, edits, emit, fail, forward, frozen_launch, opencode, parse_launch_config,
    refuse_config, route_hook_from, Input, DEFAULT_EVENT, FORWARD, FROZEN_FORWARD,
};

pub(crate) fn run(python_argv: &[String]) -> i32 {
    let started = Instant::now();
    if let [flag, rest @ ..] = python_argv {
        if matches!(
            flag.as_str(),
            FORWARD | FROZEN_FORWARD | "--opencode-forward"
        ) {
            let forwarded = match flag.as_str() {
                "--opencode-forward" => opencode::forwarded(rest),
                FROZEN_FORWARD => forward::frozen(rest),
                _ => forward::budgeted(rest),
            };
            let Some(args) = forwarded else {
                eprintln!(
                    "HOL Guard blocked an invalid or expired hook launch. Run `hol-guard repair`."
                );
                return 2;
            };
            return dispatch(&args, started);
        }
    }
    dispatch(python_argv, started)
}

fn dispatch(python_argv: &[String], started: Instant) -> i32 {
    if python_argv.len() == 4 && python_argv[1] == "-I" && python_argv[2] != "-c" {
        return crate::bounded_hook_bridge_grok::run(python_argv, started);
    }
    if let Some(argument) = config_argument(python_argv)
        .filter(|argument| crate::bounded_hook_bridge_grok::names_grok(argument))
    {
        return crate::bounded_hook_bridge_grok::run_config(argument, started);
    }
    let frozen = frozen_launch(python_argv);
    let config =
        config_argument(python_argv).and_then(|argument| parse_launch_config(argument, frozen));
    let Some(config) = config else {
        return refuse_config(config_argument(python_argv), started);
    };
    let Some(deadline) = started.checked_add(config.timeout) else {
        return fail(&config.harness, DEFAULT_EVENT, false);
    };
    let Input::Read(raw) = edits::read(&config.harness, deadline) else {
        return fail(&config.harness, DEFAULT_EVENT, false);
    };
    emit(
        &config.harness,
        route_hook_from(&config, &raw, deadline, Some(python_argv)),
    )
}
