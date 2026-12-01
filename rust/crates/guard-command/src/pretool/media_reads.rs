//! Media metadata printers: `ffprobe`, `mediainfo`, `soxi`, `mdls`, `afinfo`
//! and `sips -g`.
//!
//! An agent that renders a video, records a screen capture or exports an
//! image checks the result by asking for its duration, codec or size:
//! `ffprobe -v error -show_entries format=duration -of csv=p=0 out/clip.mp4`
//! or `mdls -name kMDItemDurationSeconds out/clip.mov`. Each program opens its
//! operands, prints a few lines of metadata and writes nothing, so every
//! operand takes the same read screen `cat` takes.
//!
//! Only the options that choose what is printed are admitted. The rest reach
//! further and keep the review: `ffprobe -report` (or an inherited
//! `FFREPORT`) and `mdls -plist` write a file, `ffprobe -f` picks a demuxer
//! such as `concat` or `lavfi` that opens more inputs, `mediainfo --LogFile`
//! writes one, a `file://` template reads one, and every option to `sips`
//! other than `-g` rewrites the image.
//!
//! An operand must name a media file by its extension. A playlist (`.m3u8`,
//! `.sdp`, `.ffconcat`) lists other inputs to open, and a name with a colon
//! is a protocol (`http:`, `concat:`, `pipe:`) rather than a file. A media
//! file itself can embed a playlist that the demuxer follows, so the options
//! that print packet payloads (`-show_data`, `-show_data_hash`, any `data`
//! entry) are refused: the printed metadata then never carries the bytes of
//! a file the operand screen did not see.

use super::safe_reads::{command_read_target, verified_path_context};

/// The programs this screen knows.
pub(in crate::pretool) fn media_program(basename: &str) -> bool {
    matches!(
        basename,
        "ffprobe" | "mediainfo" | "soxi" | "mdls" | "afinfo" | "sips"
    )
}

/// Whether `arguments` only print metadata about media files the read screen
/// proves.
pub(in crate::pretool) fn safe_media_arguments(
    program: &str,
    arguments: &[String],
    context: super::PathContext<'_>,
) -> bool {
    if !verified_path_context(context.home_dir, context.cwd) {
        return false;
    }
    let mut operands = Vec::new();
    let options_ok = match program {
        // `FFREPORT` in the environment writes the same file `-report` does.
        "ffprobe" => context.ffreport_absent && ffprobe_options(arguments, &mut operands),
        "mediainfo" => plain_options(arguments, &mut operands, mediainfo_option),
        "soxi" => plain_options(arguments, &mut operands, soxi_option),
        "afinfo" => plain_options(arguments, &mut operands, afinfo_option),
        "mdls" => valued_options(arguments, &mut operands, mdls_option),
        "sips" => valued_options(arguments, &mut operands, sips_option) && sips_reads(arguments),
        _ => false,
    };
    options_ok
        && !operands.is_empty()
        && operands.len() <= 64
        && operands
            .iter()
            .all(|operand| media_operand(operand) && command_read_target(operand, context, false))
}

/// Media containers, audio files and still images. Every one of them is read
/// as the one file it names.
const MEDIA_EXTENSIONS: &[&str] = &[
    "mp4", "m4v", "m4a", "mov", "mkv", "webm", "avi", "wmv", "flv", "mpg", "mpeg", "ts", "mts",
    "m2ts", "3gp", "mp3", "wav", "flac", "ogg", "oga", "ogv", "opus", "aac", "aif", "aiff", "caf",
    "wma", "ac3", "amr", "gif", "png", "jpg", "jpeg", "webp", "heic", "heif", "avif", "tif",
    "tiff", "bmp",
];

fn media_operand(operand: &str) -> bool {
    if operand.is_empty() || operand.starts_with('-') || operand.contains(':') {
        return false;
    }
    let name = operand.rsplit(['/', '\\']).next().unwrap_or(operand);
    name.rsplit_once('.').is_some_and(|(stem, extension)| {
        !stem.is_empty()
            && MEDIA_EXTENSIONS
                .iter()
                .any(|known| known.eq_ignore_ascii_case(extension))
    })
}

/// A value made only of the characters an ordinary option value uses.
fn value_of(value: &str, extra: &[u8]) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || b"_-.,".contains(&byte) || extra.contains(&byte)
        })
}

/// `ffprobe` takes single-dash long options. The flags print a section or
/// change how a value is printed; the valued options pick entries, streams,
/// a writer or a log level. `-i` names the input like a bare operand.
fn ffprobe_options(arguments: &[String], operands: &mut Vec<String>) -> bool {
    let mut iter = arguments.iter();
    while let Some(argument) = iter.next() {
        let Some(name) = argument.strip_prefix('-').filter(|name| !name.is_empty()) else {
            operands.push(argument.clone());
            continue;
        };
        let valid = match name.trim_start_matches('-') {
            "hide_banner" | "show_streams" | "show_format" | "show_chapters" | "show_programs"
            | "show_stream_groups" | "show_error" | "show_frames" | "show_packets"
            | "count_frames" | "count_packets" | "pretty" | "sexagesimal" | "unit" | "prefix"
            | "byte_binary_prefix" | "bitexact" => true,
            "i" => match iter.next() {
                Some(input) => {
                    operands.push(input.clone());
                    true
                }
                None => false,
            },
            "v" | "loglevel" => iter.next().is_some_and(|value| value_of(value, b"+")),
            "show_entries" => iter.next().is_some_and(|value| {
                value_of(value, b"=:") && !value.to_ascii_lowercase().contains("data")
            }),
            "select_streams" => iter.next().is_some_and(|value| value_of(value, b":")),
            "of" | "print_format" => iter.next().is_some_and(|value| value_of(value, b"=:")),
            "read_intervals" => iter.next().is_some_and(|value| value_of(value, b"%+#:")),
            "probesize" | "analyzeduration" => iter.next().is_some_and(|value| {
                !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
            }),
            _ => false,
        };
        if !valid {
            return false;
        }
    }
    true
}

/// Programs whose options all stand alone: every word that starts with a
/// dash must be one `accepts` admits, and every other word is an operand.
fn plain_options(
    arguments: &[String],
    operands: &mut Vec<String>,
    accepts: fn(&str) -> bool,
) -> bool {
    let mut separator = false;
    for argument in arguments {
        if !separator && argument == "--" {
            separator = true;
        } else if !separator && argument.starts_with('-') {
            if !accepts(argument) {
                return false;
            }
        } else {
            operands.push(argument.clone());
        }
    }
    true
}

/// Programs with options that take the next word as their value. `accepts`
/// returns `None` for an unknown option, `Some(false)` for a flag and
/// `Some(true)` for an option whose value follows.
fn valued_options(
    arguments: &[String],
    operands: &mut Vec<String>,
    accepts: fn(&str) -> Option<bool>,
) -> bool {
    let mut iter = arguments.iter();
    while let Some(argument) = iter.next() {
        if !argument.starts_with('-') {
            operands.push(argument.clone());
            continue;
        }
        match accepts(argument) {
            None => return false,
            Some(false) => {}
            Some(true) => {
                if !iter.next().is_some_and(|value| value_of(value, b":")) {
                    return false;
                }
            }
        }
    }
    true
}

/// `mediainfo` prints a report in the format `--Output` names. A template
/// is a section name and a list of `%Field%` names; a `file://` template, a
/// log file and the options that read a list of inputs are refused.
fn mediainfo_option(argument: &str) -> bool {
    if matches!(argument, "-f" | "--Full" | "--full" | "--Language=raw") {
        return true;
    }
    let Some(value) = argument
        .strip_prefix("--Output=")
        .or_else(|| argument.strip_prefix("--output="))
        .or_else(|| argument.strip_prefix("--Inform="))
        .or_else(|| argument.strip_prefix("--inform="))
    else {
        return false;
    };
    let format = matches!(
        value.to_ascii_uppercase().as_str(),
        "JSON"
            | "XML"
            | "OLDXML"
            | "HTML"
            | "TEXT"
            | "EBUCORE"
            | "EBUCORE_JSON"
            | "PBCORE"
            | "PBCORE2"
            | "MPEG-7"
            | "NISO_Z39.87"
    );
    let template = value.split_once(';').is_some_and(|(section, fields)| {
        matches!(
            section,
            "General" | "Video" | "Audio" | "Text" | "Image" | "Menu" | "Other"
        ) && !fields.is_empty()
            && fields.len() <= 256
            && fields
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"%_-., /|x=()[]\\".contains(&byte))
    });
    format || template
}

/// `soxi` flags each pick one field; `-V` with an optional digit sets the
/// verbosity.
fn soxi_option(argument: &str) -> bool {
    matches!(
        argument,
        "-t" | "-r" | "-c" | "-s" | "-d" | "-D" | "-b" | "-B" | "-p" | "-e" | "-a" | "-T"
    ) || argument
        .strip_prefix("-V")
        .is_some_and(|level| level.len() <= 1 && level.bytes().all(|b| b.is_ascii_digit()))
}

/// `afinfo` prints the audio format; its flags trim or widen that report.
fn afinfo_option(argument: &str) -> bool {
    matches!(
        argument,
        "-b" | "--brief" | "-r" | "--real" | "-i" | "--info"
    )
}

/// `mdls` prints Spotlight attributes. `-plist` writes them to a file and is
/// absent.
fn mdls_option(argument: &str) -> Option<bool> {
    match argument {
        "-name" | "-n" | "-nullMarker" => Some(true),
        "-raw" | "-r" => Some(false),
        _ => None,
    }
}

/// `sips -g` reads one image property. Every other option edits, resamples
/// or writes the image, and is absent.
fn sips_option(argument: &str) -> Option<bool> {
    match argument {
        "-g" | "--getProperty" => Some(true),
        "-1" | "--oneLine" => Some(false),
        _ => None,
    }
}

/// A `sips` command reads only when it asks for a property.
fn sips_reads(arguments: &[String]) -> bool {
    arguments
        .iter()
        .any(|argument| matches!(argument.as_str(), "-g" | "--getProperty"))
}

#[cfg(test)]
#[path = "media_reads_tests.rs"]
mod tests;
