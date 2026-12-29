//! The `sqlite3` dot-commands that only describe a database's schema.
//!
//! `sqlite3 FILE ".tables"` and `sqlite3 FILE ".schema items"` print the names
//! and the `CREATE` text the CLI reads from `sqlite_master`, the same rows a
//! `select ... from sqlite_master` query returns. Agents reach for them first
//! when they open an unfamiliar database, so holding them sent every such
//! look at a schema to review.
//!
//! Only these commands are admitted, each spelled exactly: `.tables`,
//! `.schema`, `.indexes` (and its alias `.indices`) with at most one name or
//! `LIKE` pattern, `.schema` also with `--indent` or `--nosys`, and
//! `.fullschema` with `--indent` or nothing. Every other dot-command stays
//! reviewed: `.output`, `.once`, `.import`, `.save`, `.backup`, `.read`,
//! `.load`, `.shell`, `.system` and `.cd` write files, load code, run programs
//! or move the CLI, and the rest are not needed to read a schema. The command
//! must be the whole argument, separated by single spaces, so no second
//! command can ride along on another line.
//!
//! It also holds the lists that keep a SQL argument from running anything it
//! does not show: the called functions that are refused, and the suffixes that
//! make the CLI read an argument as a script file.

/// Dot-commands that print the schema, and whether each takes a name.
const DESCRIBING: &[(&str, bool)] = &[
    ("tables", true),
    ("schema", true),
    ("indexes", true),
    ("indices", true),
    ("fullschema", false),
];

/// Options that only change how the schema text is laid out.
fn layout_option(command: &str, word: &str) -> bool {
    match command {
        "schema" => matches!(word, "--indent" | "--nosys"),
        "fullschema" => word == "--indent",
        _ => false,
    }
}

/// Whether `statement` is one schema-describing dot-command.
pub(super) fn describing_dot_command(statement: &str) -> bool {
    let Some(rest) = statement.strip_prefix('.') else {
        return false;
    };
    if rest.is_empty() || rest.contains("  ") || rest.ends_with(' ') {
        return false;
    }
    if !rest
        .bytes()
        .all(|byte| byte == b' ' || byte.is_ascii_graphic())
    {
        return false;
    }
    let mut words = rest.split(' ');
    let Some(command) = words.next() else {
        return false;
    };
    let Some(&(_, takes_name)) = DESCRIBING.iter().find(|(name, _)| *name == command) else {
        return false;
    };
    let mut named = false;
    for word in words {
        if layout_option(command, word) && !named {
            continue;
        }
        if !takes_name || named || !name_pattern(word) {
            return false;
        }
        named = true;
    }
    true
}

/// A table name or `LIKE` pattern: letters, digits, `_`, `.`, `%` and `*`.
/// Quotes, which the CLI would read as a second argument's boundary, are
/// refused with every other character.
fn name_pattern(word: &str) -> bool {
    !word.is_empty()
        && !word.starts_with('-')
        && word
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'%' | b'*'))
}

/// Functions that reach outside the database: the file helpers and the archive
/// and page extensions the shipped CLI builds in, plus extension loading. These
/// are ordinary words as well, so only a call is refused. `eval`, `sha3_query`
/// and `tryeval` run SQL handed to them as text, which the read check never sees.
pub(super) const UNSAFE_FUNCTIONS: &[&str] = &[
    "edit",
    "fsdir",
    "fts3_tokenizer",
    "load_extension",
    "eval",
    "readfile",
    "sha3_query",
    "sqlar_compress",
    "sqlar_uncompress",
    "sqlite_dbpage",
    "tryeval",
    "writefile",
    "zipfile",
];

/// Eponymous virtual tables that read files or raw pages. `FROM fsdir WHERE
/// path = ...` reads a file with no call at all, so these names are refused
/// wherever they appear, even as a column name.
pub(super) const TABLE_FUNCTIONS: &[&str] = &["fsdir", "sqlite_dbpage", "zipfile"];

/// The path of `file:PATH?mode=ro`, which opens an existing database without
/// writing to it, as `-readonly PATH` does.
///
/// `immutable=1` may stand beside the mode. Any other parameter, a `%`
/// escape, a `#` fragment or a host after `//` would let the text name
/// something other than the path it shows.
fn read_only_uri_path(value: &str) -> Option<&str> {
    let (path, query) = value.strip_prefix("file:")?.split_once('?')?;
    let path = if path.starts_with("//") {
        path.strip_prefix("//")
            .filter(|rest| rest.starts_with('/') && !rest.starts_with("//"))?
    } else {
        path
    };
    (matches!(
        query,
        "mode=ro" | "mode=ro&immutable=1" | "immutable=1&mode=ro"
    ) && !path.is_empty()
        && !path.starts_with(['~', '-', ':'])
        && !path.contains(['%', '#', '&', '*', '[', '\\']))
    .then_some(path)
}

/// The file SQLite opens for `path`: on Windows it drops the slash before a
/// drive letter, so `/C:/data/app.db` is `C:/data/app.db`.
fn opened_path(path: &str, windows: bool) -> &str {
    match path.as_bytes() {
        [b'/', drive, b':', ..] if windows && drive.is_ascii_alphabetic() => &path[1..],
        _ => path,
    }
}

/// Whether `value` opens an existing database read-only through its URI.
pub(super) fn read_only_uri(value: &str, context: super::PathContext<'_>) -> bool {
    read_only_uri_path(value).is_some_and(|path| {
        let path = opened_path(path, cfg!(windows));
        !crate::pretool::sensitive_read_path_argument(path)
            && super::read_paths::existing_regular_read_target(path, context.home_dir, context.cwd)
    })
}

/// Suffixes the CLI reads a command-line argument by as a script to run.
const SCRIPT_SUFFIXES: &[&str] = &[".clitest", ".sql", ".txt"];

/// Whether the CLI may take `argument` for the name of a script file. When
/// such a file exists it runs the file's commands instead of the text, so an
/// argument that reads as a query would run whatever the file holds. Whether
/// the file exists is not checked: it could appear between this check and the
/// run.
pub(super) fn script_file_name(argument: &str) -> bool {
    let lowered = argument.trim_end().to_ascii_lowercase();
    SCRIPT_SUFFIXES
        .iter()
        .any(|suffix| lowered.ends_with(suffix))
}

#[cfg(test)]
#[path = "sqlite_dot_reads_tests.rs"]
mod tests;

#[cfg(test)]
mod uri_tests {
    use super::{opened_path, read_only_uri_path};

    #[test]
    fn a_drive_address_names_the_file_sqlite_opens() {
        for value in [
            "file:///C:/data/app.db?mode=ro",
            "file:/C:/data/app.db?mode=ro",
        ] {
            let path = read_only_uri_path(value).unwrap();
            assert_eq!(opened_path(path, true), "C:/data/app.db");
            assert_eq!(opened_path(path, false), "/C:/data/app.db");
        }
        assert_eq!(opened_path("/data/app.db", true), "/data/app.db");
    }
}
