//! `python3 -m json.tool`, the JSON printer Python ships with.
//!
//! It parses standard input or one named file and prints it indented, as
//! `jq .` does. A second file operand is where it writes, so a call that
//! names two keeps its review, and so does an option not listed here.

/// Options that only change how the document is printed.
const LAYOUT: [&str; 6] = [
    "--compact",
    "--json-lines",
    "--no-ensure-ascii",
    "--no-indent",
    "--sort-keys",
    "--tab",
];

/// Whether this step only prints JSON it is piped, or one file a plain read
/// such as `cat` may open.
pub(super) fn reads_only(
    model: &crate::CanonicalCommandV1,
    segment: &crate::CommandSegmentV1,
    context: super::super::PathContext<'_>,
) -> bool {
    let Some(options) = super::options_before('m', &segment.arguments) else {
        return false;
    };
    let words = &segment.arguments[options.program..];
    let input = match words.split_first() {
        Some((module, rest)) if module == "json.tool" => input_file(rest),
        _ => return false,
    };
    let readable = match input {
        Some(Some(file)) => {
            super::super::read_paths::verified_path_context(context.home_dir, context.cwd)
                && super::super::safe_reads::command_read_target(file, context, false)
        }
        Some(None) => segment.pipeline_index > 0,
        None => false,
    };
    readable && super::loads_only_its_own_modules(&options, model, segment, context)
}

/// The one file the call names, `Some(None)` when it reads standard input,
/// and `None` when the words may do anything else.
fn input_file(words: &[String]) -> Option<Option<&str>> {
    let mut file = None;
    let mut words = words.iter().map(String::as_str);
    while let Some(word) = words.next() {
        if LAYOUT.contains(&word) {
            continue;
        }
        if word == "--indent" {
            words.next().filter(|value| count(value))?;
        } else if let Some(value) = word.strip_prefix("--indent=") {
            count(value).then_some(())?;
        } else if word.is_empty()
            || word.starts_with('-')
            // A brace list becomes several words, and the second is written.
            || word.contains(['{', '}'])
            || file.replace(word).is_some()
        {
            return None;
        }
    }
    Some(file)
}

fn count(value: &str) -> bool {
    (1..=2).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::input_file;

    fn words(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn one_file_or_none_is_read() {
        for (text, file) in [
            ("", None),
            ("--sort-keys", None),
            ("--indent 2 --no-ensure-ascii", None),
            ("data.json", Some("data.json")),
            ("--indent=2 data.json --compact", Some("data.json")),
            ("--json-lines rows.jsonl", Some("rows.jsonl")),
        ] {
            assert_eq!(input_file(&words(text)), Some(file), "{text}");
        }
    }

    #[test]
    fn a_second_file_or_an_unknown_option_is_refused() {
        for text in [
            "data.json out.json",
            "{data,out}.json",
            "- out.json",
            "--ind 2 data.json",
            "--indent out.json",
            "--indent",
            "--outfile out.json",
            "-- data.json",
        ] {
            assert_eq!(input_file(&words(text)), None, "{text}");
        }
    }
}
