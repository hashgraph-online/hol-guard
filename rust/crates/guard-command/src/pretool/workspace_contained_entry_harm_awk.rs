//! What an `awk` program does beyond printing: the commands it starts (D2)
//! and the files it writes over (D5).

use std::sync::LazyLock;

use regex::Regex;

/// A pipe out of `print`, or into `getline`.
static PIPES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bprintf?\b[^;}\n|]*(\|\||[^;}\n|])*?\|($|[^|])|\|&|(^|[^|])\|\s*getline\b")
        .expect("static pattern")
});
/// A file taken in, or a function called by a name the program works out.
static LOADS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"@\s*(load|include)\b|@\w+\s*\(").expect("static pattern"));
/// A redirection of `print`, up to the end of its target.
static WRITES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bprintf?\b[^;}\n>]*[^;}\n>=-]?>\s*(?P<target>[^>=\s;}][^;}\n]*)")
        .expect("static pattern")
});

/// Whether the program starts a command or is one Guard does not read.
pub(super) fn runs_unread_code(arguments: &[&str]) -> bool {
    arguments.iter().any(|word| {
        let from_file = ["-f", "-E", "-i", "-l"]
            .iter()
            .any(|flag| word.starts_with(flag))
            || ["--file", "--exec", "--include", "--load"]
                .iter()
                .any(|flag| word.starts_with(flag));
        // `@load` and `@include` take in a file, and `@name()` calls by name.
        from_file
            || word.contains("system")
            || LOADS.is_match(&without_strings(word))
            || PIPES.is_match(&without_strings(word))
    })
}

/// The files the program writes over, or `None` when a target is not a
/// literal name.
pub(super) fn written(arguments: &[&str]) -> Option<Vec<String>> {
    let mut targets = Vec::new();
    for word in arguments {
        let code = without_strings(word);
        for found in WRITES.captures_iter(&code) {
            let target = found.name("target")?;
            // Blanking keeps every offset, so the literal is read in place.
            let literal = word.get(target.start()..target.end())?.trim();
            let literal = literal.trim_end_matches(['\'', ' ']);
            let name = literal.strip_prefix('"')?.strip_suffix('"')?;
            if name.contains('"') {
                return None;
            }
            targets.push(name.to_owned());
        }
    }
    Some(targets)
}

/// `program` with the inside of each string blanked, byte for byte.
fn without_strings(program: &str) -> String {
    let (mut inside, mut escaped) = (false, false);
    let mut bytes = program.as_bytes().to_vec();
    for byte in &mut bytes {
        let quote = *byte == b'"' && !escaped;
        escaped = inside && *byte == b'\\' && !escaped;
        if quote {
            inside = !inside;
        } else if inside {
            *byte = b'_';
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}
