//! Names a Cargo or Go test run selects by: the test-name filter of
//! `cargo test` and `cargo nextest run` (the `TESTNAME` operand, the libtest
//! filters and `--skip` values after `--`, a nextest `-E` filterset), the
//! package and target names Cargo builds (`-p`, `--test`, `--bin`,
//! `--example`, `--bench`, `--exclude`), and the `-run`, `-skip`, `-bench`
//! and `-list` patterns of `go test`.
//!
//! Each value is compared against the tests the run already built or the
//! targets its manifest declares. None is opened as a file, so a credential
//! word in a test name (`cargo test redacts_api_key`) or a target named for
//! the scanner it tests is not a sensitive target. The run itself still
//! meets every other screen.
//!
//! The mask is withheld from the whole segment when an option it does not
//! know could take the next word as its value, when a value is shaped like a
//! path, and when libtest is told to write a `--logfile`.

/// Cargo options whose value names a package or a build target.
const CARGO_NAME_OPTIONS: &[&str] = &[
    "-p",
    "--package",
    "--test",
    "--bin",
    "--example",
    "--bench",
    "--exclude",
];

/// Cargo and nextest options whose value is kept in view.
const CARGO_VALUE_OPTIONS: &[&str] = &[
    "-F",
    "--features",
    "--target",
    "--target-dir",
    "--manifest-path",
    "-j",
    "--jobs",
    "--profile",
    "-P",
    "--cargo-profile",
    "--color",
    "--message-format",
    "--config",
    "-Z",
    "--lockfile-path",
    "--artifact-dir",
    "--test-threads",
    "--retries",
    "--run-ignored",
    "--status-level",
    "--final-status-level",
    "--success-output",
    "--failure-output",
    "--partition",
];

/// Cargo and nextest options that take no value.
const CARGO_FLAGS: &[&str] = &[
    "--lib",
    "--bins",
    "--tests",
    "--benches",
    "--examples",
    "--all-targets",
    "--doc",
    "--no-run",
    "--no-fail-fast",
    "--fail-fast",
    "--workspace",
    "--all",
    "-r",
    "--release",
    "--all-features",
    "--no-default-features",
    "--locked",
    "--offline",
    "--frozen",
    "-q",
    "--quiet",
    "-v",
    "-vv",
    "--verbose",
    "--ignore-rust-version",
    "--keep-going",
    "--future-incompat-report",
    "--no-capture",
    "--nocapture",
    "--no-tests=pass",
    "--no-tests=warn",
    "--no-tests=fail",
];

/// Options of the libtest harness, after Cargo's `--`, that take no value.
const LIBTEST_FLAGS: &[&str] = &[
    "--exact",
    "--nocapture",
    "--no-capture",
    "--ignored",
    "--include-ignored",
    "--show-output",
    "--list",
    "-q",
    "--quiet",
    "--test",
    "--bench",
    "--force-run-in-process",
    "--report-time",
    "--ensure-time",
    "--shuffle",
];

/// Libtest options whose value is kept in view.
const LIBTEST_VALUE_OPTIONS: &[&str] = &[
    "--test-threads",
    "--format",
    "--color",
    "-Z",
    "--shuffle-seed",
];

/// `go test` options whose value is a pattern over test names.
const GO_NAME_OPTIONS: &[&str] = &["-run", "-skip", "-bench", "-list"];

/// `go test` options whose value is kept in view.
const GO_VALUE_OPTIONS: &[&str] = &[
    "-count",
    "-timeout",
    "-cpu",
    "-parallel",
    "-tags",
    "-benchtime",
    "-p",
    "-covermode",
    "-coverpkg",
    "-coverprofile",
    "-mod",
    "-modfile",
    "-o",
    "-ldflags",
    "-gcflags",
    "-shuffle",
    "-fuzztime",
    "-vet",
];

/// `go test` options that take no value.
const GO_FLAGS: &[&str] = &[
    "-v",
    "-race",
    "-cover",
    "-short",
    "-json",
    "-failfast",
    "-benchmem",
    "-x",
    "-n",
    "-a",
    "-trimpath",
];

/// The argument positions of the segment holding a name the run selects by,
/// or `None` when the segment is not a Cargo or Go test run whose names can
/// all be read.
pub(super) fn name_values(executable: &str, arguments: &[String]) -> Option<Vec<usize>> {
    // A trailing `2>&1` is a redirect, not a name: it joins the run's stderr
    // to the pipe and opens no file, so it stays in view unmasked.
    let arguments = match arguments.split_last() {
        Some((last, rest)) if last == "2>&1" => rest,
        _ => arguments,
    };
    match executable {
        "cargo" => cargo_name_values(arguments),
        "go" => go_name_values(arguments),
        _ => None,
    }
}

fn cargo_name_values(arguments: &[String]) -> Option<Vec<usize>> {
    // Cargo may expand response files before parsing options. Do not mask
    // any names if the invocation contains such an opaque argument.
    if arguments.iter().any(|argument| argument.starts_with('@')) {
        return None;
    }
    let mut start = 0;
    // A `+toolchain` selector comes before the subcommand.
    if arguments.first()?.starts_with('+') {
        start = 1;
    }
    let nextest = match arguments.get(start)?.as_str() {
        "test" | "t" => false,
        "nextest" if matches!(arguments.get(start + 1)?.as_str(), "run" | "r") => true,
        _ => return None,
    };
    let start = start + if nextest { 2 } else { 1 };
    let end = arguments[start..]
        .iter()
        .position(|argument| argument == "--")
        .map_or(arguments.len(), |offset| start + offset);
    let mut masked = Vec::new();
    let mut position = start;
    while position < end {
        let argument = arguments[position].as_str();
        if let Some((option, value)) = argument
            .split_once('=')
            .filter(|_| argument.starts_with("--"))
        {
            if CARGO_NAME_OPTIONS.contains(&option) || (nextest && option == "--filterset") {
                name(value)?;
                masked.push(position);
            } else if !CARGO_VALUE_OPTIONS.contains(&option) && !CARGO_FLAGS.contains(&argument) {
                return None;
            }
        } else if CARGO_NAME_OPTIONS.contains(&argument)
            || (nextest && matches!(argument, "-E" | "--filterset"))
        {
            let value = arguments.get(position + 1).filter(|_| position + 1 < end)?;
            name(value)?;
            masked.push(position + 1);
            position += 1;
        } else if CARGO_VALUE_OPTIONS.contains(&argument) {
            if position + 1 >= end {
                return None;
            }
            position += 1;
        } else if argument.starts_with('-') {
            if !CARGO_FLAGS.contains(&argument) {
                return None;
            }
        } else {
            name(argument)?;
            masked.push(position);
        }
        position += 1;
    }
    masked.extend(libtest_name_values(arguments, end + 1)?);
    Some(masked)
}

/// The filters and `--skip` values libtest reads after Cargo's `--`.
fn libtest_name_values(arguments: &[String], start: usize) -> Option<Vec<usize>> {
    let mut masked = Vec::new();
    let mut position = start;
    while position < arguments.len() {
        let argument = arguments[position].as_str();
        if argument == "--skip" {
            let value = arguments.get(position + 1)?;
            name(value)?;
            masked.push(position + 1);
            position += 1;
        } else if let Some(value) = argument.strip_prefix("--skip=") {
            name(value)?;
            masked.push(position);
        } else if LIBTEST_VALUE_OPTIONS.contains(&argument) {
            arguments.get(position + 1)?;
            position += 1;
        } else if argument.starts_with('-') {
            let option = argument
                .split_once('=')
                .map_or(argument, |(option, _)| option);
            if !LIBTEST_FLAGS.contains(&argument) && !LIBTEST_VALUE_OPTIONS.contains(&option) {
                return None;
            }
        } else {
            name(argument)?;
            masked.push(position);
        }
        position += 1;
    }
    Some(masked)
}

fn go_name_values(arguments: &[String]) -> Option<Vec<usize>> {
    if arguments.first()? != "test" {
        return None;
    }
    let mut masked = Vec::new();
    let mut position = 1;
    while position < arguments.len() {
        let argument = arguments[position].as_str();
        // Everything after `-args` goes to the test binary unread here.
        if argument == "-args" {
            break;
        }
        let spelled = argument
            .strip_prefix('-')
            .map(|rest| format!("-{}", rest.trim_start_matches('-')));
        match spelled
            .as_deref()
            .map(|option| option.split_once('=').unwrap_or((option, "")))
        {
            Some((option, value)) if argument.contains('=') => {
                if GO_NAME_OPTIONS.contains(&option) {
                    go_pattern(value)?;
                    masked.push(position);
                } else if !GO_VALUE_OPTIONS.contains(&option) && !GO_FLAGS.contains(&option) {
                    return None;
                }
            }
            Some((option, _)) if GO_NAME_OPTIONS.contains(&option) => {
                go_pattern(arguments.get(position + 1)?)?;
                masked.push(position + 1);
                position += 1;
            }
            Some((option, _)) if GO_VALUE_OPTIONS.contains(&option) => {
                arguments.get(position + 1)?;
                position += 1;
            }
            Some((option, _)) if GO_FLAGS.contains(&option) => {}
            Some(_) => return None,
            // A package pattern stays in view.
            None => {}
        }
        position += 1;
    }
    Some(masked)
}

/// A value that reads only as a name or a pattern over names, never as a
/// path or response file: no separator, no shell expansion characters,
/// and no leading `.`, `~`, `-` or `@`.
fn name(value: &str) -> Option<()> {
    (!value.is_empty()
        && !value.starts_with(['.', '~', '-', '@'])
        && !value.contains(['/', '\\', '{', '}', '*', '?', '[']))
    .then_some(())
}

/// A `go test` name pattern. Go matches each `/`-separated element against
/// one level of subtests, so a separator belongs to the pattern; the value
/// still never starts like a path or an option, nor holds shell expansion
/// characters. A pattern that cannot be proved literal keeps its screen.
fn go_pattern(value: &str) -> Option<()> {
    (!value.is_empty()
        && !value.starts_with(['.', '~', '-'])
        && !value.contains(['\\', '{', '}', '*', '?', '[']))
    .then_some(())
}

#[cfg(test)]
#[test]
fn cargo_response_file_arguments_keep_the_name_mask_off() {
    for arguments in [
        &["+nightly", "test", "-Z", "argfile", "@.env"][..],
        &["test", "--test=@secrets"][..],
        &["test", "--config", "@fixture", "secret_scan"][..],
    ] {
        let arguments = arguments
            .iter()
            .map(|value| (*value).to_owned())
            .collect::<Vec<_>>();
        assert!(name_values("cargo", &arguments).is_none());
    }
    let ordinary = vec!["test".to_owned(), "secret_scan".to_owned()];
    assert_eq!(name_values("cargo", &ordinary), Some(vec![1]));
}

#[cfg(test)]
#[test]
fn glob_shaped_test_filters_keep_the_name_mask_off() {
    for pattern in ["secret*", "secret?", "secret[ab]"] {
        let cargo = vec!["test".to_owned(), pattern.to_owned()];
        let go = vec!["test".to_owned(), "-run".to_owned(), pattern.to_owned()];
        assert!(name_values("cargo", &cargo).is_none(), "{pattern}");
        assert!(name_values("go", &go).is_none(), "{pattern}");
    }
    let cargo = vec!["test".to_owned(), "secret_scan".to_owned()];
    let go = vec![
        "test".to_owned(),
        "-run".to_owned(),
        "TestSecret".to_owned(),
    ];
    assert_eq!(name_values("cargo", &cargo), Some(vec![1]));
    assert_eq!(name_values("go", &go), Some(vec![2]));
}

#[cfg(test)]
#[path = "test_filter_text_tests.rs"]
mod tests;
