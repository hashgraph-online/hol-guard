//! File operands of a read that follows a `cd` into a tool folder.

use crate::CommandSegmentV1;

/// The words a later step opens as files. A `grep` that filters standard
/// input opens none, and neither does `echo` or `pwd`. `sed` opens the words
/// after its script. After `--`, a dash-prefixed word is a file.
///
/// `head`, `tail`, `sort` and `uniq` use the same option grammar as their
/// read proofs, so a count or a parallelism value is not checked as a path.
pub(super) fn file_operands(step: &CommandSegmentV1) -> impl Iterator<Item = &str> {
    reader_file_operands(step)
        .unwrap_or_else(|| spelled_file_operands(step))
        .into_iter()
}

/// Operands named by the reader that will open them, when that reader
/// accepts the option line.
fn reader_file_operands(step: &CommandSegmentV1) -> Option<Vec<&str>> {
    match step.executable.as_deref() {
        Some(name @ ("head" | "tail")) => {
            crate::pretool::safe_reads::head_tail_file_operands(&step.arguments, name == "tail")
        }
        Some("sort") => {
            let mut operands = Vec::new();
            crate::pretool::stdin_filter_sort::safe_sort_arguments(&step.arguments, &mut operands)
                .then_some(operands)
        }
        Some("uniq") => {
            let mut operands = Vec::new();
            crate::pretool::stdin_filter_options::safe_uniq_arguments(
                &step.arguments,
                &mut operands,
            )
            .then_some(operands)
        }
        _ => None,
    }
}

/// A spelling scan used when the reader has no operand list of its own, or
/// when that reader does not accept the option line.
fn spelled_file_operands(step: &CommandSegmentV1) -> Vec<&str> {
    let executable = step.executable.as_deref();
    let opens_files = matches!(
        executable,
        Some("cat" | "head" | "tail" | "wc" | "ls" | "stat" | "sort" | "uniq" | "cut" | "sed")
    );
    let mut operands = Vec::new();
    if opens_files {
        let mut rest_are_files = false;
        let mut skip_sed_script = executable == Some("sed");
        let mut sed_expression = false;
        let mut skip_option_value = false;
        for word in &step.arguments {
            if executable == Some("sed") && !rest_are_files && word == "-e" {
                sed_expression = true;
                skip_sed_script = false;
                continue;
            }
            if sed_expression {
                sed_expression = false;
                continue;
            }
            if skip_option_value {
                skip_option_value = false;
                continue;
            }
            if !rest_are_files && word == "--" {
                rest_are_files = true;
                continue;
            }
            if !rest_are_files && word.starts_with('-') {
                skip_option_value =
                    executable.is_some_and(|name| option_takes_separate_value(name, word));
                continue;
            }
            if skip_sed_script {
                skip_sed_script = false;
                continue;
            }
            operands.push(word.as_str());
        }
    }
    // The metadata reader lets a format-shaped word through without a path
    // proof, so the route check does the same rather than treating `.%N` as
    // a hidden file.
    if executable == Some("stat") {
        operands.retain(|word| !inert_stat_format(word));
    }
    operands
}

/// A `stat` format the metadata reader does not treat as a path.
fn inert_stat_format(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.contains('%')
        && !value.starts_with(['~', '-'])
        && !value.contains(['/', '\\', '*', '?', '[', '$', '`', '\n', '\r', '\0'])
}

/// Whether `flag` is a separate option whose next word is its value, not a
/// file. Attached values such as `-d:` and `-f1` stay on the flag itself.
fn option_takes_separate_value(executable: &str, flag: &str) -> bool {
    match executable {
        "head" | "tail" => matches!(flag, "-n" | "-c" | "--lines" | "--bytes"),
        "cut" => matches!(
            flag,
            "-d" | "-f" | "-b" | "-c" | "--delimiter" | "--fields" | "--bytes" | "--characters"
        ),
        // A short cluster takes the next word only when its first value
        // letter is also its last, as in `-rt`. `-tt` already carries the
        // separator, so the following word stays a file.
        "sort" => {
            matches!(flag, "-k" | "-t" | "-S" | "--key" | "--field-separator")
                || flag.strip_prefix('-').is_some_and(|cluster| {
                    !cluster.starts_with('-')
                        && cluster
                            .char_indices()
                            .find(|&(_, letter)| matches!(letter, 'k' | 't' | 'S'))
                            .is_some_and(|(index, _)| index + 1 == cluster.len())
                })
        }
        "uniq" => matches!(flag, "-f" | "-s" | "-w"),
        "stat" => {
            matches!(flag, "-c" | "--format" | "--printf")
                || (matches!(flag, "-f" | "-t")
                    && cfg!(any(
                        target_os = "macos",
                        target_os = "freebsd",
                        target_os = "netbsd",
                        target_os = "openbsd",
                        target_os = "dragonfly"
                    )))
        }
        _ => false,
    }
}
