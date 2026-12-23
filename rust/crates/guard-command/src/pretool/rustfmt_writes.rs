//! `rustfmt` rewriting named Rust source files in place.
//!
//! rustfmt rewrites each file operand and every out-of-line child module it
//! declares (`mod name;`, optionally redirected with `#[path = ...]`). Each
//! operand must pass the same bounded write proof as a native file write, and
//! a file that declares any out-of-line module stays reviewed, because its
//! children would be rewritten without that proof. The rustup proxy that
//! starts rustfmt must only be able to pick an official toolchain. rustfmt's
//! own configuration files select formatting options and run no code. With
//! `--check` or `--emit stdout` nothing is written, so `rustfmt_check_children`
//! decides which children it may read instead, and a run on standard input
//! names no file at all.

use std::io::Read;

const MAX_TARGETS: usize = 16;
const MAX_SOURCE_BYTES: u64 = 1024 * 1024;
const EDITIONS: [&str; 4] = ["2015", "2018", "2021", "2024"];

// An explicit rustup selector may install a toolchain or select an unverified
// formatter. Recognition of the rustfmt program does not establish that its
// selected toolchain is present or official.
pub(super) const TOOLCHAIN_SELECTOR_REVIEW: &str = "native_rustfmt_toolchain_selector_review";
pub(super) const MIXED_REWRITE_REVIEW: &str = "native_rustfmt_mixed_rewrite_review";

fn is_rustfmt(segment: &crate::CommandSegmentV1) -> bool {
    segment.executable.as_deref().is_some_and(|program| {
        let basename = super::executable_basename(program);
        basename.eq_ignore_ascii_case("rustfmt") || basename.eq_ignore_ascii_case("rustfmt.exe")
    })
}

pub(super) fn has_toolchain_selector(model: &crate::CanonicalCommandV1) -> bool {
    model.segments.iter().any(|segment| {
        is_rustfmt(segment) && segment.arguments.iter().any(|arg| arg.starts_with('+'))
    })
}

/// A recognized named-file rewrite is only proven as the whole command.
/// In a mixed chain the unproved write is an intrinsic risk, not merely an
/// unrecognized tool that extension or connector permission may lift.
pub(super) fn has_mixed_rewrite(model: &crate::CanonicalCommandV1) -> bool {
    model.segments.len() > 1
        && model.segments.iter().any(|segment| {
            is_rustfmt(segment) && invocation(&segment.arguments).is_some_and(|run| run.writes)
        })
}

/// Shape only: the original command names a cwd change and a single
/// formatter rewrite. The caller still must prove the successful cwd and
/// the standalone mutation; a stripped read prefix never has this shape.
pub(super) fn is_direct_cwd_rewrite(model: &crate::CanonicalCommandV1) -> bool {
    let [cwd, rewrite] = model.segments.as_slice() else {
        return false;
    };
    cwd.executable.as_deref() == Some("cd")
        && is_rustfmt(rewrite)
        && invocation(&rewrite.arguments).is_some_and(|run| run.writes)
}

/// What one `rustfmt` invocation names: the files it formats and whether it
/// writes them back.
struct Invocation<'a> {
    targets: Vec<&'a str>,
    writes: bool,
}

/// `--check` and `--emit stdout` print instead of writing, and with no file
/// operand rustfmt formats its standard input to standard output. A leading
/// `+name` can cause rustup to install a missing toolchain, even for a print.
/// Explicit selectors stay reviewed until the selected formatter is proven installed.
fn invocation(arguments: &[String]) -> Option<Invocation<'_>> {
    let mut targets = Vec::new();
    let mut prints = false;
    let mut index = 0;
    while let Some(argument) = arguments.get(index) {
        match argument.as_str() {
            "--check" => prints = true,
            "-l" | "--files-with-diff" | "-q" | "--quiet" => {}
            "--edition" | "--emit" => {
                index += 1;
                let value = arguments.get(index)?;
                if !option_value(argument, value, &mut prints) {
                    return None;
                }
            }
            _ => {
                if let Some((name, value)) = argument
                    .split_once('=')
                    .filter(|(name, _)| matches!(*name, "--edition" | "--emit"))
                {
                    if !option_value(name, value, &mut prints) {
                        return None;
                    }
                } else if argument.starts_with('+') || argument.starts_with('-') {
                    // The rustup proxy may install an explicit toolchain, so
                    // it is not proven read-only even when its name is official.
                    return None;
                } else {
                    targets.push(argument.as_str());
                }
            }
        }
        index += 1;
    }
    let writes = !prints && !targets.is_empty();
    (targets.len() <= MAX_TARGETS).then_some(Invocation { targets, writes })
}

fn option_value(name: &str, value: &str, prints: &mut bool) -> bool {
    match name {
        "--edition" => EDITIONS.contains(&value),
        _ if value == "stdout" => {
            *prints = true;
            true
        }
        _ => false,
    }
}

/// A `rustfmt` step the proof admits. A rewrite has to be the whole command.
/// A run that only prints may follow other printing runs: none of them
/// writes, so nothing before it can swap the files its proof screened. A run
/// on standard input names no file at all, so it may stand anywhere a pipe or
/// an input redirect (projected as one) feeds it.
pub(super) fn admitted(
    model: &crate::CanonicalCommandV1,
    segment: &crate::CommandSegmentV1,
    context: super::PathContext<'_>,
) -> bool {
    let Some(invocation) = invocation(&segment.arguments) else {
        return false;
    };
    let placed = if invocation.targets.is_empty() {
        segment.pipeline_index > 0
    } else if invocation.writes {
        model.segments.len() == 1
    } else {
        only_printing_runs_before(model, segment)
    };
    placed && invocation_proven(&invocation, context)
}

/// The argument proof alone, without the step's place in the command.
#[cfg(test)]
pub(super) fn safe_rustfmt_arguments(
    arguments: &[String],
    context: super::PathContext<'_>,
) -> bool {
    invocation(arguments).is_some_and(|invocation| invocation_proven(&invocation, context))
}

fn invocation_proven(invocation: &Invocation<'_>, context: super::PathContext<'_>) -> bool {
    super::rust_toolchain::rustfmt_proxy_is_official(context)
        && invocation.targets.iter().all(|target| {
            target.ends_with(".rs")
                && super::safe_reads::bounded_native_file_write_target(
                    target,
                    context.home_dir,
                    context.cwd,
                )
                && source_without_child_modules(target, context.cwd, !invocation.writes)
        })
}

/// Every step before this one is a `rustfmt` run that writes no file, and no
/// stage runs beside it in a pipe, where it could swap a file mid-read.
fn only_printing_runs_before(
    model: &crate::CanonicalCommandV1,
    segment: &crate::CommandSegmentV1,
) -> bool {
    let Some(position) = model
        .segments
        .iter()
        .position(|candidate| candidate.span == segment.span)
    else {
        return false;
    };
    segment.pipeline_index == 0
        && model
            .segments
            .get(position + 1)
            .is_none_or(|next| next.pipeline_index == 0)
        && model.segments[..position].iter().all(|earlier| {
            earlier.pipeline_index == 0
                && !earlier.text.contains('>')
                && earlier
                    .executable
                    .as_deref()
                    .is_some_and(|program| super::executable_basename(program) == "rustfmt")
                && invocation(&earlier.arguments).is_some_and(|run| !run.writes)
        })
}

/// An in-place format refuses any out-of-line child, which it would rewrite
/// without a write proof. `--check` writes nothing, so its children only need
/// to be local, plain Rust sources it may read.
fn source_without_child_modules(target: &str, cwd: Option<&str>, check_only: bool) -> bool {
    let path = std::path::Path::new(target);
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else if let Some(cwd) = cwd.filter(|cwd| std::path::Path::new(cwd).is_absolute()) {
        std::path::Path::new(cwd).join(path)
    } else {
        return false;
    };
    let Ok(metadata) = std::fs::symlink_metadata(&path) else {
        return false;
    };
    if !metadata.is_file() || metadata.len() > MAX_SOURCE_BYTES {
        return false;
    }
    let mut source = String::new();
    crate::pretool::regular_file::open_regular(&path)
        .and_then(|file| file.take(MAX_SOURCE_BYTES + 1).read_to_string(&mut source))
        .is_ok_and(|read| read as u64 <= MAX_SOURCE_BYTES)
        && (!declares_out_of_line_module(&source)
            || (check_only
                && super::rustfmt_check_children::check_reads_only_local_children(&path)))
}

/// Rust permits comments anywhere ordinary whitespace is permitted.
/// Skip comments conservatively, including nested block comments. An
/// unterminated block is untrusted, so callers refuse formatting.
pub(super) fn skip_trivia(source: &str, mut offset: usize) -> Option<usize> {
    loop {
        let remaining = source.get(offset..)?;
        if remaining.starts_with("//") {
            offset += remaining.find('\n').unwrap_or(remaining.len());
            continue;
        }
        if remaining.starts_with("/*") {
            offset += 2;
            let mut depth = 1_usize;
            while depth != 0 {
                let next = source.get(offset..)?;
                if next.starts_with("/*") {
                    depth += 1;
                    offset += 2;
                } else if next.starts_with("*/") {
                    depth -= 1;
                    offset += 2;
                } else {
                    offset += next.chars().next()?.len_utf8();
                }
            }
            continue;
        }
        if let Some(ch) = remaining.chars().next().filter(|ch| ch.is_whitespace()) {
            offset += ch.len_utf8();
            continue;
        }
        return Some(offset);
    }
}

/// Over-approximates out-of-line declarations, including comments as trivia.
/// Matching inside a string or a comment may conservatively trigger review.
fn declares_out_of_line_module(source: &str) -> bool {
    let identifier = |character: char| character.is_alphanumeric() || character == '_';
    source.match_indices("mod").any(|(start, _)| {
        if source[..start].chars().next_back().is_some_and(identifier) {
            return false;
        }
        let after_keyword = start + 3;
        let Some(after) = source.get(after_keyword..) else {
            return true;
        };
        if !after.starts_with(char::is_whitespace)
            && !after.starts_with("//")
            && !after.starts_with("/*")
        {
            return false;
        }
        let Some(name_start) = skip_trivia(source, after_keyword) else {
            return true;
        };
        let rest = &source[name_start..];
        let name_end = rest
            .find(|character: char| !(identifier(character) || character == '#'))
            .unwrap_or(rest.len());
        // Rust identifiers include Unicode XID_Start characters. If we cannot
        // recognize a name after `mod`, fail closed instead of allowing a
        // formatter to rewrite an unverified child module.
        if name_end == 0 {
            return true;
        }
        match skip_trivia(source, name_start + name_end) {
            // Only `mod name { ... }` is demonstrably in-line. Unknown
            // Unicode identifier continuation or punctuation stays reviewed.
            Some(next) => !source[next..].starts_with('{'),
            None => true,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::{
        declares_out_of_line_module, has_mixed_rewrite, invocation, is_direct_cwd_rewrite,
    };

    #[test]
    fn explicit_toolchain_selection_is_not_a_proven_read_only_invocation() {
        for arguments in [
            "+1.89 --emit stdout lib.rs",
            "+stable --check lib.rs",
            "+nightly-2026-01-05 --check lib.rs",
            "+mytools --check lib.rs",
            "--check +stable lib.rs",
        ] {
            let words: Vec<String> = arguments.split_whitespace().map(str::to_owned).collect();
            assert!(invocation(&words).is_none(), "{arguments}");
        }
        for arguments in [
            "--check lib.rs",
            "--emit stdout lib.rs",
            "--check",
            "--emit stdout",
        ] {
            let words: Vec<String> = arguments.split_whitespace().map(str::to_owned).collect();
            assert!(!invocation(&words).expect(arguments).writes, "{arguments}");
        }
    }

    #[test]
    fn mixed_rewrite_floor_only_covers_recognized_writes_in_a_chain() {
        for (command, expected) in [
            ("rustfmt --check src/lib.rs; rustfmt src/lib.rs", true),
            ("rustfmt src/lib.rs && rustfmt --check src/lib.rs", true),
            ("rustfmt src/lib.rs | head -1", true),
            ("rustfmt src/lib.rs", false),
            (
                "rustfmt --check src/lib.rs; rustfmt --emit stdout src/lib.rs",
                false,
            ),
            ("cat src/lib.rs | rustfmt --emit stdout", false),
            ("echo hi && pwd", false),
            ("rustfmt +stable --check src/lib.rs; pwd", false),
        ] {
            let model = crate::parse_command(&crate::CommandModelRequestV1 {
                command: command.to_owned(),
                dialect: "posix".to_owned(),
                transport: "shell_string".to_owned(),
                extraction_provenance: "guard-shell".to_owned(),
            })
            .unwrap();
            assert_eq!(has_mixed_rewrite(&model), expected, "{command}");
        }
    }

    #[test]
    fn direct_cwd_rewrite_shape_does_not_accept_extra_segments() {
        for (command, expected) in [
            ("cd src && rustfmt lib.rs", true),
            ("cd src; rustfmt lib.rs", true), // Shape only: not proof of a successful cd.
            ("pwd; cd src && rustfmt lib.rs", false),
            ("ls && cd src && rustfmt lib.rs", false),
            ("git status && cd src && rustfmt lib.rs", false),
            ("cd src && rustfmt lib.rs && pwd", false),
            ("cd src && rustfmt --check lib.rs", false),
            ("rustfmt lib.rs", false),
        ] {
            let model = crate::parse_command(&crate::CommandModelRequestV1 {
                command: command.to_owned(),
                dialect: "posix".to_owned(),
                transport: "shell_string".to_owned(),
                extraction_provenance: "guard-shell".to_owned(),
            })
            .unwrap();
            assert_eq!(is_direct_cwd_rewrite(&model), expected, "{command}");
        }
    }

    #[test]
    fn child_module_screen() {
        for source in [
            "mod child;",
            "pub mod child ;\nfn main() {}",
            "#[path = \"/tmp/x.rs\"]\nmod r#type;",
            "mod outer {\n    mod inner;\n}",
            "pub(crate)\tmod\nchild\n;",
            "mod child /**/;",
            "mod child // comment\n;",
            "mod /* outer /* nested */ remaining */ child;",
            "#[path = \"../.github/workflows/check.rs\"] mod child /**/;",
            "mod /* unterminated",
            "#[path = \"../.github/workflows/check.rs\"] mod ℘;",
            "#[path = \"../.github/workflows/check.rs\"] mod a·b;",
            "#[path = \"../.github/workflows/check.rs\"] mod a‿b;",
            "#[path = \"../.github/workflows/check.rs\"] mod e\u{301}x;",
        ] {
            assert!(declares_out_of_line_module(source), "{source}");
        }
        for source in [
            "pub fn name() -> &'static str {\n    \"fixture\"\n}\n",
            "mod tests {\n    #[test]\n    fn ok() {}\n}",
            "fn module(); let model = 1;",
            "mod nested { mod helper {} }",
            "fn modern() {}",
            "",
        ] {
            assert!(!declares_out_of_line_module(source), "{source}");
        }
    }
}
