//! The viewers that decompress straight to standard output.
//!
//! `zcat` and its siblings are the decompressor's `--stdout` mode under a
//! fixed name: each prints what it reads and none of them has an option that
//! names a file to write. What one does to a file is what `cat` does to it,
//! so the operand goes through the same bounded, sensitive-path-aware read
//! proof.
//!
//! The decompressors' own names replace the file they read unless `-c`
//! (`--stdout`) is spelled, so they are read only with it: `gunzip -c`,
//! `gzip -dc`, `bzip2 -dc`, `xz -dc`, `unxz -c` or `zstd -dc` is the viewer
//! under another name, and its remaining options go through that viewer's
//! screen. A compressor without `-d` keeps its review, and so do `zstd -o`
//! and `xz --files`, which name further files.
//!
//! The session can add options the command does not show. gzip reads `GZIP`,
//! bzip2 reads `BZIP` and `BZIP2`, and xz reads `XZ_OPT` and `XZ_DEFAULTS`.
//! `XZ_OPT=--files=list` makes `xz -dc` open every name in that list, so a
//! decompressor read is proven only when neither the session nor the command
//! sets one of those variables.

/// The `zcat`/`gzcat` options that carry no value. `-l` lists a member table
/// and `-t` tests integrity; both only print.
///
/// `-S`/`--suffix` is deliberately absent. When the operand names nothing,
/// gzip retries the name with a suffix appended, and the suffix `-S` carries
/// is the first one it tries, so `zcat -f --suffix=nv .e` opens `.env` while
/// the read proof only ever saw `.e`. Refusing the option keeps the file gzip
/// opens within one of the fixed compression suffixes of the proven operand.
const GZIP_READING_FLAGS: &str = "fqvrtlnN";

/// The `bzcat` options that carry no value.
const BZIP2_READING_FLAGS: &str = "sqvfk";

/// The `xzcat`/`lzcat` options that carry no value.
const XZ_READING_FLAGS: &str = "qvQ";

/// The `zstdcat` options that carry no value. `-D` names a dictionary file,
/// and `-o` names one to write, so neither is here.
const ZSTD_READING_FLAGS: &str = "qvfk";

/// `zstd` reads the number for `-T` and `-M` out of the same word (`-T4`,
/// `-M32MB`) rather than off the next one, unlike the `xz` options spelled
/// the same way. Screening them as flags that take the next word would hand
/// `zstdcat -T report.gz` its own operand and leave nothing proven read.
const ZSTD_ATTACHED_VALUE_FLAGS: &str = "TM";

/// The `zstdcat` long options that carry no value.
const ZSTD_READING_LONG: &[&str] = &[
    "quiet",
    "verbose",
    "force",
    "keep",
    "decompress",
    "stdout",
    "to-stdout",
    "no-check",
];

/// The `zstdcat` long options that carry a thread count or a memory bound.
const ZSTD_NUMBER_LONG: &[&str] = &["threads", "memory", "memlimit", "memlimit-decompress"];

/// The compressed formats `zstd` reads. `--format` names one of them; it
/// never names a file.
const ZSTD_FORMATS: &[&str] = &["zstd", "gzip", "xz", "lzma", "lz4"];

/// The value `zstd` takes out of the same word for `-T` and `-M`. `zstd`
/// stops at the digits and parses whatever is left in the word as further
/// flags, so `-To decoded.txt` is `-T` followed by the `-o` that names a file
/// to write — a value the generic screen would have read as harmless text.
/// Only a plain count with one of `zstd`'s size suffixes is read here.
fn zstd_number(value: &str) -> bool {
    let suffix = value.trim_start_matches(|character: char| character.is_ascii_digit());
    value.len() > suffix.len() && matches!(suffix, "" | "K" | "M" | "KB" | "MB" | "KiB" | "MiB")
}

/// One `zstdcat` short cluster. A flag the screen has not read, and an
/// attached value that is not a plain count, keep the command under review.
fn zstd_short_cluster(cluster: &str) -> bool {
    let mut characters = cluster.chars();
    while let Some(flag) = characters.next() {
        if ZSTD_READING_FLAGS.contains(flag) {
            continue;
        }
        if !ZSTD_ATTACHED_VALUE_FLAGS.contains(flag) {
            return false;
        }
        return zstd_number(characters.as_str());
    }
    !cluster.is_empty()
}

/// `zstdcat`'s option line. It is screened here rather than by the shared
/// filter screen because `zstd` parses its short options itself: the rest of
/// a word after `-T` or `-M` is more flags once the digits run out, not the
/// flag's value.
fn zstd_arguments<'a>(arguments: &'a [String], operands: &mut Vec<&'a str>) -> bool {
    let mut after_options = false;
    for argument in arguments {
        let value = argument.as_str();
        if after_options || !value.starts_with('-') || value == "-" {
            operands.push(value);
            continue;
        }
        if value == "--" {
            after_options = true;
            continue;
        }
        if let Some(long) = value.strip_prefix("--") {
            let (name, attached) = match long.split_once('=') {
                Some((name, attached)) => (name, Some(attached)),
                None => (long, None),
            };
            match (name, attached) {
                (name, None) if ZSTD_READING_LONG.contains(&name) => continue,
                (name, Some(attached))
                    if ZSTD_NUMBER_LONG.contains(&name) && zstd_number(attached) =>
                {
                    continue
                }
                ("format", Some(attached)) if ZSTD_FORMATS.contains(&attached) => continue,
                _ => return false,
            }
        }
        if !zstd_short_cluster(&value[1..]) {
            return false;
        }
    }
    true
}

/// Variables that add options to gzip, bzip2 or xz. Tar's own variables do
/// not change what those programs open.
pub(super) const STEERING_VARIABLES: [&str; 5] = ["GZIP", "BZIP", "BZIP2", "XZ_OPT", "XZ_DEFAULTS"];

/// Whether neither the session nor this command adds options a decompressor
/// reads from its environment.
pub(super) fn environment_clear(
    segment: &crate::CommandSegmentV1,
    context: super::PathContext<'_>,
) -> bool {
    context.psql_environment.decompressor_options_unset
        && !segment
            .environment_names
            .iter()
            .any(|name| STEERING_VARIABLES.contains(&name.to_ascii_uppercase().as_str()))
}

/// Whether this name is one of the fixed decompress-to-stdout viewers, or a
/// decompressor that becomes one when it is told to print.
pub(super) fn decompress_viewer(tool: &str) -> bool {
    matches!(
        tool,
        "zcat" | "gzcat" | "bzcat" | "xzcat" | "lzcat" | "zstdcat"
    ) || decompressor(tool).is_some()
}

/// The viewer a decompressor runs as, and whether its name alone already
/// decompresses.
fn decompressor(tool: &str) -> Option<(&'static str, bool)> {
    Some(match tool {
        "gzip" => ("zcat", false),
        "gunzip" => ("zcat", true),
        "bzip2" => ("bzcat", false),
        "bunzip2" => ("bzcat", true),
        "xz" => ("xzcat", false),
        "unxz" => ("xzcat", true),
        "lzma" => ("lzcat", false),
        "unlzma" => ("lzcat", true),
        "zstd" => ("zstdcat", false),
        "unzstd" => ("zstdcat", true),
        _ => return None,
    })
}

/// A decompressor's option line, read as its viewer's once `-c` and `-d`
/// are taken out. Without `-c` it writes a file, and a compressor without
/// `-d` compresses, so either keeps the command under review. Each operand
/// is handed back as the word the command spells.
fn printing_decompressor<'a>(
    tool: &str,
    arguments: &'a [String],
    operands: &mut Vec<&'a str>,
) -> bool {
    let Some((viewer, decompresses)) = decompressor(tool) else {
        return false;
    };
    let (mut prints, mut decompresses) = (false, decompresses);
    let mut after_options = false;
    let mut screened: Vec<String> = Vec::new();
    for argument in arguments {
        let value = argument.as_str();
        if after_options || !value.starts_with('-') || value == "-" {
            screened.push(value.to_owned());
            continue;
        }
        after_options = value == "--";
        match value.strip_prefix("--") {
            Some("stdout" | "to-stdout") => prints = true,
            Some("decompress" | "uncompress") => decompresses = true,
            Some(_) => screened.push(value.to_owned()),
            None => {
                prints |= value.contains('c');
                decompresses |= value.contains('d');
                let rest: String = value[1..]
                    .chars()
                    .filter(|c| !matches!(c, 'c' | 'd'))
                    .collect();
                if !rest.is_empty() {
                    screened.push(format!("-{rest}"));
                }
            }
        }
    }
    let mut found: Vec<&str> = Vec::new();
    if !(prints && decompresses && decompress_arguments(viewer, &screened, &mut found)) {
        return false;
    }
    let mut originals = arguments.iter().map(String::as_str);
    for operand in found {
        match originals.find(|word| *word == operand) {
            Some(word) => operands.push(word),
            None => return false,
        }
    }
    true
}

/// One viewer's option line. A name this screen does not know proves nothing
/// and keeps the command under review.
pub(super) fn decompress_arguments<'a>(
    tool: &str,
    arguments: &'a [String],
    operands: &mut Vec<&'a str>,
) -> bool {
    match tool {
        "zcat" | "gzcat" => super::stdin_filter_options::screen_options(
            arguments,
            operands,
            GZIP_READING_FLAGS,
            "",
            &[
                "force",
                "quiet",
                "verbose",
                "recursive",
                "list",
                "test",
                "no-name",
                "name",
                "keep",
                "decompress",
                "stdout",
                "to-stdout",
            ],
            &[],
        ),
        "bzcat" => super::stdin_filter_options::screen_options(
            arguments,
            operands,
            BZIP2_READING_FLAGS,
            "",
            &[
                "small",
                "quiet",
                "verbose",
                "force",
                "keep",
                "decompress",
                "stdout",
            ],
            &[],
        ),
        "xzcat" | "lzcat" => super::stdin_filter_options::screen_options(
            arguments,
            operands,
            XZ_READING_FLAGS,
            "TM",
            &[
                "quiet",
                "verbose",
                "no-warn",
                "robot",
                "keep",
                "force",
                "decompress",
                "stdout",
                "single-stream",
                "ignore-check",
            ],
            &[
                "threads",
                "memlimit",
                "memlimit-decompress",
                "format",
                "check",
            ],
        ),
        "zstdcat" => zstd_arguments(arguments, operands),
        _ => printing_decompressor(tool, arguments, operands),
    }
}
