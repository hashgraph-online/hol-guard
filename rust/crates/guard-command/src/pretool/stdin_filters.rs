//! Text filters that read their input rather than change anything.
//!
//! After a pipe these filters only reshape the proven producer's output, so
//! the options alone are screened. Given a file operand they open that file,
//! which is the ordinary read `cat` proves, so each operand takes the same
//! read proof. `tr` never opens a file: every operand is a character set.
//! `uniq` is the exception that writes — `uniq INPUT OUTPUT` truncates the
//! second operand — so only a single operand is proven for it.
//!
//! `paste`, `join` and `column` belong here for the same reason: each one
//! joins or lays out the columns of what it reads and has no option that
//! names a file to write.
//!
//! `ul` and `tsort` render what they read the same way, and the `zcat`
//! family does it through a decompressor. `numfmt` is not one of them: it
//! rewrites the numbers it is handed and opens no file, so it is screened by
//! `safe_number_arguments` rather than taking a read proof for an operand.
//!
//! `strings`, `hexdump`, `xxd`, `pr`, `shuf` and `iconv` belong here too:
//! each prints a rendering of what it reads. `xxd` is the second exception
//! that writes — `xxd INPUT OUTPUT` truncates its second operand — so only a
//! single operand is proven for it.
//!
//! `nl`, `tac`, `rev`, `fold`, `expand`, `unexpand`, `fmt` and `comm` number,
//! reverse, wrap, retab, reflow or compare the lines of what they read, and
//! none of them has an option that names a file to write either.

/// Enough operands for an ordinary command line, not a fan-out.
const MAX_INPUTS: usize = 16;

/// The text filters this module screens.
///
/// The names live here, beside the proof that reads their arguments, so the
/// two places that decide a filter is read-only cannot drift apart: the
/// segment proof dispatches on this set, and the `cd` compound screen admits
/// the same set by name before running that proof.
pub(super) fn text_filter_program(name: &str) -> bool {
    matches!(
        name,
        "sort"
            | "uniq"
            | "cut"
            | "tr"
            | "paste"
            | "join"
            | "column"
            | "nl"
            | "tac"
            | "rev"
            | "fold"
            | "expand"
            | "unexpand"
            | "fmt"
            | "comm"
            | "strings"
            | "hexdump"
            | "xxd"
            | "pr"
            | "shuf"
            | "iconv"
            | "ul"
            | "tsort"
            | "zcat"
            | "gzcat"
            | "bzcat"
            | "xzcat"
            | "lzcat"
            | "zstdcat"
    ) || super::decompress_reads::decompress_viewer(name)
}

/// Whether a later pipeline stage only filters standard input. A decompressor
/// also reads options from the session, so that stage is proven only when
/// neither the session nor the command sets one of those variables.
pub(super) fn safe_stdin_segment(
    tool: &str,
    segment: &crate::CommandSegmentV1,
    context: super::PathContext<'_>,
) -> bool {
    safe_arguments(tool, &segment.arguments)
        && (!super::decompress_reads::decompress_viewer(tool)
            || super::decompress_reads::environment_clear(segment, context))
}

pub(super) fn safe_arguments(tool: &str, arguments: &[String]) -> bool {
    match tool {
        "sort" => {
            let mut operands: Vec<&str> = Vec::new();
            super::stdin_filter_sort::safe_sort_arguments(arguments, &mut operands)
                && operands.is_empty()
        }
        "uniq" => {
            let mut operands: Vec<&str> = Vec::new();
            super::stdin_filter_options::safe_uniq_arguments(arguments, &mut operands)
                && operands.is_empty()
        }
        "cut" => safe_cut_arguments(arguments),
        "tr" => safe_tr_arguments(arguments),
        "base64" | "base32" => safe_base64_arguments(arguments),
        "paste" => {
            let mut operands: Vec<&str> = Vec::new();
            super::stdin_filter_options::safe_paste_arguments(arguments, &mut operands)
                && stdin_operands(&operands)
        }
        "column" => {
            let mut operands: Vec<&str> = Vec::new();
            super::stdin_filter_options::safe_column_arguments(arguments, &mut operands)
                && operands.is_empty()
        }
        "nl" | "tac" | "rev" | "fold" | "expand" | "unexpand" | "fmt" => {
            let mut operands: Vec<&str> = Vec::new();
            layout_arguments(tool, arguments, &mut operands) && operands.is_empty()
        }
        "strings" | "hexdump" | "xxd" | "pr" | "shuf" | "iconv" | "ul" | "tsort" => {
            let mut operands: Vec<&str> = Vec::new();
            dump_arguments(tool, arguments, &mut operands) && operands.is_empty()
        }
        name if super::decompress_reads::decompress_viewer(name) => {
            let mut operands: Vec<&str> = Vec::new();
            super::decompress_reads::decompress_arguments(name, arguments, &mut operands)
                && operands.is_empty()
        }
        _ => false,
    }
}

/// The dump and paging filters, each with its own option line. A tool this
/// dispatcher does not name proves nothing and keeps the command under
/// review.
fn dump_arguments<'a>(tool: &str, arguments: &'a [String], operands: &mut Vec<&'a str>) -> bool {
    match tool {
        "strings" => super::dump_filter_options::safe_strings_arguments(arguments, operands),
        "hexdump" => super::dump_filter_options::safe_hexdump_arguments(arguments, operands),
        "xxd" => super::dump_filter_options::safe_xxd_arguments(arguments, operands),
        "pr" => super::dump_filter_options::safe_pr_arguments(arguments, operands),
        "shuf" => super::dump_filter_options::safe_shuf_arguments(arguments, operands),
        "ul" => super::dump_filter_options::safe_ul_arguments(arguments, operands),
        "tsort" => super::dump_filter_options::safe_tsort_arguments(arguments, operands),
        "numfmt" => super::dump_filter_options::safe_numfmt_arguments(arguments, operands),
        "iconv" => super::dump_filter_options::safe_iconv_arguments(arguments, operands),
        _ => false,
    }
}

/// One layout filter's option line. Each of these reshapes the lines of what
/// it reads; none of them has an option that names a file to write.
fn layout_arguments<'a>(tool: &str, arguments: &'a [String], operands: &mut Vec<&'a str>) -> bool {
    match tool {
        "nl" => super::stdin_filter_options::safe_nl_arguments(arguments, operands),
        "tac" => super::stdin_filter_options::safe_tac_arguments(arguments, operands),
        "rev" => super::stdin_filter_options::safe_rev_arguments(arguments, operands),
        "fold" => super::stdin_filter_options::safe_fold_arguments(arguments, operands),
        "expand" | "unexpand" => {
            super::stdin_filter_options::safe_expand_arguments(arguments, operands)
        }
        "fmt" => super::stdin_filter_options::safe_fmt_arguments(arguments, operands),
        "comm" => super::stdin_filter_options::safe_comm_arguments(arguments, operands),
        _ => false,
    }
}

/// `paste - -` reads standard input twice to pair its lines, so a dash is the
/// one operand a piped `paste` may carry.
fn stdin_operands(operands: &[&str]) -> bool {
    operands.iter().all(|operand| *operand == "-")
}

fn short_flags(value: &str, allowed: &str) -> bool {
    value
        .strip_prefix('-')
        .is_some_and(|flags| !flags.is_empty() && flags.chars().all(|flag| allowed.contains(flag)))
}

/// `tr` never opens a file: every operand is a character set. Only the set
/// options are admitted and at most two sets follow them.
fn safe_tr_arguments(arguments: &[String]) -> bool {
    let mut sets = 0;
    let mut after_options = false;
    for argument in arguments {
        if !after_options && argument == "--" {
            after_options = true;
            continue;
        }
        if !after_options && argument.starts_with('-') && argument.len() > 1 {
            if !(short_flags(argument, "cCdst")
                || matches!(
                    argument.as_str(),
                    "--complement" | "--delete" | "--squeeze-repeats" | "--truncate-set1"
                ))
            {
                return false;
            }
            continue;
        }
        sets += 1;
    }
    (1..=2).contains(&sets)
}

/// `base64` and `base32` over standard input, writing only to stdout. The two
/// carry the same option line. Any operand or `-i`/`-o` names a file (BSD
/// spells input and output that way), so neither is admitted; only decode,
/// garbage and line-wrap options are.
fn safe_base64_arguments(arguments: &[String]) -> bool {
    let wrap = super::base64_reads::safe_wrap_count;
    let mut pending_wrap = false;
    for argument in arguments {
        if pending_wrap {
            if !wrap(argument) {
                return false;
            }
            pending_wrap = false;
            continue;
        }
        match argument.as_str() {
            "-d" | "-D" | "--decode" | "--ignore-garbage" => {}
            "-w" | "-b" => pending_wrap = true,
            other => {
                let value = other
                    .strip_prefix("--wrap=")
                    .or_else(|| other.strip_prefix("--break="))
                    .or_else(|| other.strip_prefix("-w"))
                    .or_else(|| other.strip_prefix("-b"));
                if !value.is_some_and(wrap) {
                    return false;
                }
            }
        }
    }
    !pending_wrap
}

fn safe_cut_arguments(arguments: &[String]) -> bool {
    let mut operands = Vec::new();
    cut_arguments(arguments, &mut operands) && operands.is_empty()
}

/// `cut`'s option grammar, collecting the file operands it was given.
fn cut_arguments<'a>(arguments: &'a [String], operands: &mut Vec<&'a str>) -> bool {
    let mut selection = None;
    let mut delimiter = false;
    let mut index = 0;
    while index < arguments.len() {
        let argument = &arguments[index];
        if matches!(argument.as_str(), "-s" | "-n") {
            index += 1;
            continue;
        }
        let Some(option) = argument.strip_prefix('-') else {
            operands.push(argument.as_str());
            index += 1;
            continue;
        };
        let mut chars = option.chars();
        let Some(flag) = chars.next() else {
            return false;
        };
        if !matches!(flag, 'b' | 'c' | 'f' | 'd') {
            return false;
        }
        let attached = chars.as_str();
        let value = if attached.is_empty() {
            index += 1;
            let Some(value) = arguments.get(index) else {
                return false;
            };
            value.as_str()
        } else {
            attached
        };
        if flag == 'd' {
            if delimiter || !single_delimiter(value) {
                return false;
            }
            delimiter = true;
        } else {
            if selection.is_some() || !bounded_selection(value) {
                return false;
            }
            selection = Some(flag);
        }
        index += 1;
    }
    selection.is_some() && (!delimiter || selection == Some('f'))
}

fn bounded_selection(value: &str) -> bool {
    if value.is_empty() || value.len() > 64 {
        return false;
    }
    let number = |text: &str| {
        (!text.is_empty() && text.len() <= 6 && text.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| text.parse::<u32>().ok())
            .flatten()
            .filter(|number| *number > 0)
    };
    value.split(',').all(|part| {
        if let Some((start, end)) = part.split_once('-') {
            if start.is_empty() && end.is_empty() {
                return false;
            }
            let start = if start.is_empty() {
                Some(1)
            } else {
                number(start)
            };
            let end = if end.is_empty() {
                Some(u32::MAX)
            } else {
                number(end)
            };
            matches!((start, end), (Some(start), Some(end)) if start <= end)
        } else {
            number(part).is_some()
        }
    })
}

/// The same filters given a file operand instead of a pipe. Every operand is
/// opened for reading, so every operand takes the ordinary read proof.
/// `numfmt` rewrites the numbers it is handed and reads standard input when
/// it is handed none, so every operand is a number and none of them opens a
/// file. A word that is not one of the numbers `numfmt` scales keeps the
/// command under review rather than taking a read proof it never earns.
pub(super) fn safe_number_arguments(arguments: &[String]) -> bool {
    let mut operands: Vec<&str> = Vec::new();
    super::dump_filter_options::safe_numfmt_arguments(arguments, &mut operands)
        && operands.len() <= MAX_INPUTS
        && operands.iter().all(|operand| numeric_operand(operand))
}

/// One number as `numfmt` reads it: digits with at most one fraction, and one
/// of the unit letters it scales by, `i` marking the binary spellings. A sign
/// is left out because the screen reads a leading dash as an option.
fn numeric_operand(operand: &str) -> bool {
    let (number, suffix) =
        match operand.find(|character: char| !character.is_ascii_digit() && character != '.') {
            Some(index) => operand.split_at(index),
            None => (operand, ""),
        };
    let mut parts = number.split('.');
    let whole = parts.next().unwrap_or_default();
    let fraction = parts.next();
    parts.next().is_none()
        && !whole.is_empty()
        && fraction.is_none_or(|fraction| !fraction.is_empty())
        && matches!(
            suffix,
            "" | "K"
                | "M"
                | "G"
                | "T"
                | "P"
                | "E"
                | "Z"
                | "Y"
                | "R"
                | "Q"
                | "Ki"
                | "Mi"
                | "Gi"
                | "Ti"
                | "Pi"
                | "Ei"
                | "Zi"
                | "Yi"
                | "Ri"
                | "Qi"
        )
}

/// Whether `segment` runs the text filter `tool` over files that pass the
/// read proof. A quoted `~` stays a folder of that name under the working
/// directory, while the read proof reads it as home, so it is refused.
pub(super) fn safe_file_segment(
    tool: &str,
    segment: &crate::CommandSegmentV1,
    context: super::PathContext<'_>,
) -> bool {
    safe_file_arguments(tool, &segment.arguments, context)
        && super::directory_targets::home_targets_unquoted(segment)
        && (!super::decompress_reads::decompress_viewer(tool)
            || super::decompress_reads::environment_clear(segment, context))
}

fn safe_file_arguments(tool: &str, arguments: &[String], context: super::PathContext<'_>) -> bool {
    let mut operands: Vec<&str> = Vec::new();
    let options_proven = match tool {
        "sort" => super::stdin_filter_sort::safe_sort_arguments(arguments, &mut operands),
        "uniq" => super::stdin_filter_options::safe_uniq_arguments(arguments, &mut operands),
        "cut" => cut_arguments(arguments, &mut operands),
        "paste" => super::stdin_filter_options::safe_paste_arguments(arguments, &mut operands),
        "join" => super::stdin_filter_options::safe_join_arguments(arguments, &mut operands),
        "column" => super::stdin_filter_options::safe_column_arguments(arguments, &mut operands),
        "nl" | "tac" | "rev" | "fold" | "expand" | "unexpand" | "fmt" | "comm" => {
            layout_arguments(tool, arguments, &mut operands)
        }
        name if super::decompress_reads::decompress_viewer(name) => {
            super::decompress_reads::decompress_arguments(name, arguments, &mut operands)
        }
        other => dump_arguments(other, arguments, &mut operands),
    };
    let maximum = match tool {
        "uniq" => 1,
        // `join` pairs exactly two sorted inputs, and `comm` compares two.
        "join" | "comm" => 2,
        // `xxd INPUT OUTPUT` truncates the second operand.
        "xxd" => 1,
        _ => MAX_INPUTS,
    };
    // A file operand is opened, so it takes the read proof `cat` takes, and
    // that proof only holds against a verified home and working directory.
    // Without them the screen reads the spelling alone, which cannot tell a
    // plain name from a link to a secret. The stdin forms above are unaffected.
    super::safe_reads::verified_path_context(context.home_dir, context.cwd)
        && options_proven
        && !operands.is_empty()
        && operands.len() <= maximum
        && operands.iter().all(|operand| {
            // The proof reads a trimmed name, while the shell opens the word
            // as spelled, so a padded name could open a different file.
            operand.trim() == *operand
                && retry_names(tool, operand, context)
                    .all(|name| super::safe_reads::command_read_target(&name, context, false))
        })
}

/// The names a viewer may open for `operand`. The gzip family retries a
/// name that opens nothing with each of its known suffixes added, so for a
/// missing name every one of them must pass the read proof the spelled name
/// passes.
fn retry_names<'a>(
    tool: &str,
    operand: &'a str,
    context: super::PathContext<'_>,
) -> impl Iterator<Item = String> + 'a {
    const GZIP_SUFFIXES: [&str; 7] = ["", ".gz", ".z", "-z", "_z", "-gz", ".Z"];
    let retries = matches!(tool, "zcat" | "gzcat" | "gzip" | "gunzip") && !opens(operand, context);
    let suffixes: &[&str] = if retries {
        &GZIP_SUFFIXES
    } else {
        &GZIP_SUFFIXES[..1]
    };
    suffixes
        .iter()
        .map(move |suffix| format!("{operand}{suffix}"))
}

/// Whether `operand` names something that opens now, following links as
/// gzip does. Anything else counts as missing, so its retries are proven.
fn opens(operand: &str, context: super::PathContext<'_>) -> bool {
    let path = match super::read_paths::expand_home_read_path(operand, context.home_dir) {
        Some(expanded) => std::path::PathBuf::from(expanded),
        None if operand.starts_with('~') => return false,
        None if std::path::Path::new(operand).is_absolute() => std::path::PathBuf::from(operand),
        None => match context.cwd {
            Some(cwd) => std::path::Path::new(cwd).join(operand),
            None => return false,
        },
    };
    std::fs::metadata(path).is_ok()
}

/// One delimiter character. A tab is the separator tabular output really
/// carries, and the shell writes it out before Guard reads the word — `-d
/// $'\t'` and a quoted tab both arrive here as the character itself — so it
/// is admitted by name while the other control characters stay out.
fn single_delimiter(value: &str) -> bool {
    let mut characters = value.chars();
    let Some(character) = characters.next() else {
        return false;
    };
    characters.next().is_none() && (character == '\t' || !character.is_control())
}
