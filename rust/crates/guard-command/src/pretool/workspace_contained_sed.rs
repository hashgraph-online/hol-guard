//! Sed may edit workspace files, but must not execute its input as commands.
use super::super::contained_wrapper::output_filters::sed_script::workspace_script;
/// Whether a segment runs no `sed` script that executes a command: a `sed`
/// itself, the `sed` a `find ... -exec sed ... {} +` runs over each file it
/// found, or the `sed` an `xargs` runs over the names it reads. Every other
/// program passes.
pub(super) fn segment_without_execution(name: &str, arguments: &[String]) -> bool {
    match name {
        "sed" | "gsed" => arguments_without_execution(arguments),
        "find" => crate::find_exec_sed(arguments)
            .is_none_or(|edit| arguments_without_execution(&edit[1..])),
        "xargs" => crate::xargs_sed_edit(Some(name), arguments)
            .is_none_or(|edit| arguments_without_execution(&edit[1..])),
        _ => true,
    }
}

fn edits_in_place(words: &[String]) -> bool {
    words.iter().any(|word| {
        word == "-i"
            || word == "--in-place"
            || word.starts_with("--in-place=")
            || (word.starts_with("-i") && word.len() > 2)
    })
}

/// Whether segment `index` is an `xargs sed` edit whose names the screens
/// cannot bound: no rooted listing search feeds it directly, or a root of
/// that search reaches the whole workspace, which a `find` edit is refused
/// for as well.
pub(super) fn xargs_edit_unbounded(
    segments: &[crate::CommandSegmentV1],
    index: usize,
    workspace: &std::path::Path,
    below: usize,
) -> bool {
    let Some(segment) = segments.get(index) else {
        return false;
    };
    let name = segment
        .executable
        .as_deref()
        .map(super::super::executable_basename);
    // `sed -n 1,3p` only prints. It is not an edit, so a missing listing root
    // must not keep the read out of the workspace sandbox.
    if crate::xargs_sed_edit(name, &segment.arguments).is_none_or(|child| !edits_in_place(child)) {
        return false;
    }
    // A `**` component can reach every directory under its root, which the
    // parent-based breadth check does not see (`./**/*` has the parent
    // `./**`), so any target spelled with one keeps its review.
    crate::parser_xargs_edit::edit_targets(segments, index).is_none_or(|roots| {
        roots
            .iter()
            .any(|root| root.contains("**") || super::removal::broad_target(root, workspace, below))
    })
}

/// Execution commands/flags are GNU sed extensions, so screen the GNU argv
/// interpretation. BSD sed rejects e rather than executing it; its separate
/// -i suffix must not make a valid GNU edit fail this execution screen.
/// Files and unknown options retain review because their scripts are unread.
pub(super) fn arguments_without_execution(arguments: &[String]) -> bool {
    let mut scripts = Vec::new();
    let mut positional: Vec<&str> = Vec::new();
    let mut index = 0;
    let mut options = true;
    while let Some(argument) = arguments.get(index) {
        index += 1;
        // POSIXLY_CORRECT (including inherited environment) stops GNU option
        // permutation at the first operand. Later -e must not hide that script.
        // An empty BSD -i suffix is harmless under this alternate interpretation.
        if options && argument.starts_with('-') && argument != "-" {
            if let Some(script) = positional.first() {
                if !workspace_script(script) {
                    return false;
                }
            }
        }
        if options && argument == "--" {
            options = false;
            continue;
        }
        if !options || argument == "-" || !argument.starts_with('-') {
            positional.push(argument.as_str());
            continue;
        }
        if let Some(long) = argument.strip_prefix("--") {
            let (name, value) = long
                .split_once('=')
                .map_or((long, None), |(n, v)| (n, Some(v)));
            match name {
                "expression" => {
                    let value = match value {
                        Some(v) => v,
                        None => {
                            let Some(v) = arguments.get(index) else {
                                return false;
                            };
                            index += 1;
                            v
                        }
                    };
                    scripts.push(value);
                }
                "in-place" => {}
                "quiet" | "silent" | "regexp-extended" | "separate" | "unbuffered"
                | "null-data" | "zero-terminated" | "posix" | "sandbox" | "debug"
                    if value.is_none() => {}
                _ => return false,
            }
            continue;
        }
        let flags = &argument[1..];
        for (offset, flag) in flags.char_indices() {
            match flag {
                'n' | 'E' | 'r' | 's' | 'u' | 'z' => {}
                'e' => {
                    let rest = &flags[offset + 1..];
                    let script = if rest.is_empty() {
                        let Some(v) = arguments.get(index) else {
                            return false;
                        };
                        index += 1;
                        v.as_str()
                    } else {
                        rest
                    };
                    scripts.push(script);
                    break;
                }
                'i' | 'I' => {
                    break;
                }
                _ => return false,
            }
        }
    }
    if scripts.is_empty() {
        let Some(script) = positional.first() else {
            return false;
        };
        scripts.push(script);
    }
    scripts.into_iter().all(workspace_script)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn safe(args: &[&str]) -> bool {
        arguments_without_execution(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }
    #[test]
    fn generic_workspace_admission_does_not_hide_sed_execution() {
        let ws = crate::pretool::workspace_contained_tests::workspace("sed-execution", true);
        for (command, expected) in [
            (
                r"cat README.md | sed -E 's/\/tmp\/scratch-[a-z0-9]+/TMPDIR/e'",
                false,
            ),
            ("sed -e 'e rm tracked.txt' README.md", false),
            ("sed --expression='s/a/b/e' README.md", false),
            ("sed -ne's/a/b/e' README.md", false),
            ("sed -f commands.sed README.md", false),
            ("sed 'e printf SAFE_PROBE' README.md -e 's/a/b/'", false),
            (
                "POSIXLY_CORRECT=1 sed 'e printf SAFE_PROBE' README.md -e 's/a/b/'",
                false,
            ),
            ("sed -i '' -e 's/a/b/g' README.md", true),
            ("sed -i.bak 's/a/b/g' README.md", true),
            ("sed -n '1,5p' README.md", true),
            ("find . -type f -exec sed -i '' 's/a/b/g' {} +", true),
            (r"find . -type f -exec sed -i 's/\._reset(/x/g' {} +", true),
            ("find . -type f -exec sed -i 's/a/b/g' {} +", true),
            ("find . -type f -exec sed -i 's/a/b/e' {} +", false),
            ("find . -type f -exec sed -i -f edits.sed {} +", false),
            (r"find . -type f -exec sed -i 's/a/b/g' {} \;", true),
        ] {
            let model = crate::parse_command(&crate::CommandModelRequestV1 {
                command: command.into(),
                dialect: "posix".into(),
                transport: "shell_string".into(),
                extraction_provenance: "pre-tool-generic".into(),
            })
            .unwrap();
            assert_eq!(
                super::super::command_shape(&model, &ws, Some(command)).is_some(),
                expected,
                "{command}"
            );
        }
        let _ = std::fs::remove_dir_all(ws);
    }
    #[test]
    fn execution_stays_reviewed_in_every_script_position() {
        assert!(arguments_without_execution(
            &["-i", "s/a/b/", "file"].map(String::from)
        ));
        for args in [
            vec!["-E", r"s/\/tmp\/scratch-[a-z0-9]+/TMPDIR/e"],
            vec!["-e", "s/a/b/e"],
            vec!["--expression=s/a/b/e"],
            vec!["-nes/a/b/e"],
            vec!["e rm tracked.txt"],
            vec!["-i", "s/a/b/e", "file"],
            vec!["e printf SAFE_PROBE", "file", "-e", "s/a/b/"],
            vec!["s/a/b/e", "--expression=s/a/b/"],
            vec!["-nf", "script"],
            vec!["--file=script"],
            vec!["--exp=s/a/b/e"],
            vec!["-e", "s/a/b/", "-e", "e rm tracked.txt"],
            vec!["w output\ne rm tracked.txt"],
        ] {
            assert!(!safe(&args), "{args:?}");
        }
    }
    #[test]
    fn workspace_file_effects_and_literal_letters_remain_supported() {
        for args in [
            vec!["-E", "s/a/e/g", "file"],
            vec!["-n", "1,5p", "file"],
            vec!["-i", "", "s/a/b/", "file"],
            vec!["-i.bak", "s/a/b/", "file"],
            vec!["-i", "-e", "s/a/b/", "file"],
            vec!["-i", "", "-e", "s/a/b/", "file"],
            vec!["s/a/b/", "file", "-n"],
            vec!["s/a/b/w output; e literal-filename"],
            vec!["r input; e literal-filename"],
            vec!["a e literal-text"],
        ] {
            assert!(safe(&args), "{args:?}");
        }
    }
}
