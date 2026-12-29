//! Read-only `sqlite3` queries against a local database file.
//!
//! The shipped shape is `sqlite3 [OUTPUT OPTIONS] FILE "select ..." [...]`:
//! the CLI opens the named database, runs each SQL argument in turn and exits.
//! Only that shape is proven. Every statement must be a `SELECT` (or a `WITH` whose body is
//! one), because SQLite accepts a data-modifying statement wherever a query
//! fits, so each statement after a `;` is read the same way as the first.
//! The schema-describing pragmas (`table_info`, `index_list` and the like) are
//! the one other statement admitted, and only without a `= value`.
//!
//! Dot-commands stay reviewed, except the few that only print the schema
//! (`.tables`, `.schema`, `.indexes`; see `sqlite_dot_reads`). `.output`,
//! `.once`, `.import`, `.save`, `.backup`, `.read`, `.load`, `.shell` and
//! `.system` write files, load code or run programs.
//!
//! Without `-init`, the CLI runs a startup script -- the XDG
//! `sqlite3/sqliterc` when one is configured, `~/.sqliterc` otherwise -- and
//! that file may hold any dot-command. The read is admitted only when no such
//! file exists,
//! as `psql` is admitted only when no `~/.psqlrc` can run. `-init` names a
//! startup file of its own, so it stays reviewed rather than becoming a way to
//! point the CLI at one.

use std::path::Path;

/// Options that take no value and only shape the printed rows.
const FLAGS: &[&str] = &[
    "ascii", "bail", "batch", "box", "column", "csv", "echo", "header", "headers", "html", "json",
    "line", "list", "markdown", "noheader", "quote", "readonly", "table",
];

/// Options whose value is printed text rather than a path or a program.
const VALUED: &[&str] = &["newline", "nullvalue", "separator"];

/// Statement keywords that write, read outside the query, or open a second
/// database. `commit`, `release` and `rollback` close a transaction a write
/// opened, so they travel with one. `end` is left out: it closes `CASE`, and a
/// transaction it could close needs a `BEGIN` this screen has already refused.
const WRITE_WORDS: &[&str] = &[
    "alter",
    "analyze",
    "attach",
    "begin",
    "commit",
    "create",
    "delete",
    "detach",
    "drop",
    "insert",
    "pragma",
    "reindex",
    "release",
    "rollback",
    "savepoint",
    "update",
    "vacuum",
];

pub(super) fn safe_sqlite3_arguments(
    arguments: &[String],
    context: super::PathContext<'_>,
) -> bool {
    admitted(arguments, context, || {
        startup_file_absent(
            context.home_dir,
            std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .as_deref(),
            std::env::var_os("XDG_CONFIG_HOME").as_deref(),
        )
    })
}

fn admitted(
    arguments: &[String],
    context: super::PathContext<'_>,
    startup_file_absent: impl FnOnce() -> bool,
) -> bool {
    let Some((database, statements)) = parse(arguments) else {
        return false;
    };
    database_argument(database, context)
        && statements.iter().all(|statement| {
            !super::sqlite_dot_reads::script_file_name(statement)
                && (read_only_statement(statement)
                    || super::sqlite_dot_reads::describing_dot_command(statement))
        })
        && startup_file_absent()
}

/// Leave the database and SQL identifiers visible to the sensitive-text
/// screen. SQLite also accepts single quotes around identifiers, so only
/// exempt literals in unambiguous comparison positions.
pub(super) fn segment_without_query_literals(segment: &crate::CommandSegmentV1) -> Option<String> {
    let executable = segment.executable.as_deref()?;
    if super::executable_basename(executable) != "sqlite3"
        || !segment.environment_names.is_empty()
        || !segment.wrapper_chain.is_empty()
        || segment.path_overridden
        || segment.tokens.len() != segment.arguments.len() + 1
    {
        return None;
    }
    let (_, statements) = parse(&segment.arguments)?;
    let &[statement] = statements.as_slice() else {
        return None;
    };
    // Tokenization can reduce shell arithmetic to a numeric placeholder.
    // Refuse the exemption before that can hide an environment reference.
    if segment.text.contains('`')
        || statement.contains('`')
        || !literal_dollars(&segment.text, statement)
        || !statement.contains('\'')
    {
        return None;
    }
    let masked = checked_statement_mask(statement, true)?.join(";");
    Some(
        std::iter::once(executable)
            .chain(segment.arguments.iter().map(|argument| {
                if std::ptr::eq(argument.as_str(), statement) {
                    masked.as_str()
                } else {
                    argument.as_str()
                }
            }))
            .collect::<Vec<_>>()
            .join(" "),
    )
}

/// With dollar signs, require a single double-quoted SQL argument whose
/// raw spelling differs only by escaping each dollar. Any expansion in
/// the prefix, split quoting or extra backslash stays under review.
fn literal_dollars(raw: &str, statement: &str) -> bool {
    if !raw.contains('$') && !statement.contains('$') {
        return true;
    }
    // The shell tokenizer retains the backslash before a dollar in
    // double quotes. Require the raw spelling to agree byte for byte.
    if !statement.contains('$') || statement.replace("\\$", "").contains(['"', '\\', '$']) {
        return false;
    }
    let quoted = format!("\"{statement}\"");
    raw.trim_ascii_end()
        .strip_suffix(&quoted)
        .is_some_and(|prefix| {
            prefix.ends_with([' ', '\t']) && !prefix.contains(['$', '"', '\'', '\\'])
        })
}

/// The database path and the statements after it, or `None` when any other
/// option appears. The CLI runs each SQL argument in turn, as if joined by
/// `;`, so every one is read the same way; at most eight are taken.
fn parse(arguments: &[String]) -> Option<(&str, Vec<&str>)> {
    let mut operands: Vec<&str> = Vec::new();
    let mut index = 0;
    while index < arguments.len() {
        let argument = arguments[index].as_str();
        index += 1;
        let Some(name) = option_name(argument) else {
            operands.push(argument);
            continue;
        };
        if FLAGS.contains(&name) {
            continue;
        }
        if !VALUED.contains(&name) {
            return None;
        }
        let value = arguments.get(index)?;
        index += 1;
        if value.contains('\0') {
            return None;
        }
    }
    match operands.split_first() {
        Some((database, statements)) if (1..=8).contains(&statements.len()) => {
            Some((database, statements.to_vec()))
        }
        _ => None,
    }
}

/// The option's name without its leading dashes. The CLI accepts one dash or
/// two for every option, and no option takes an attached `=value`.
fn option_name(argument: &str) -> Option<&str> {
    let name = argument
        .strip_prefix("--")
        .or_else(|| argument.strip_prefix('-'))?;
    (!name.is_empty() && !name.contains('=')).then_some(name)
}

/// A plain path to the database the query reads. A URI filename is read
/// only as `file:PATH?mode=ro`; any other may name a second file through
/// `?vfs=`. `:memory:` and `""` are not paths at all.
fn database_argument(value: &str, context: super::PathContext<'_>) -> bool {
    if super::sqlite_dot_reads::read_only_uri(value, context) {
        return true;
    }
    let lowered = value.to_ascii_lowercase();
    if value.is_empty()
        || value.starts_with('-')
        || lowered.starts_with("file:")
        || lowered == ":memory:"
        // `SQLITE_USE_URI` turns every filename into a URI, where a query
        // string picks the open mode and may name another file through `vfs=`.
        || value.contains('?')
        || crate::pretool::sensitive_read_path_argument(value)
    {
        return false;
    }
    super::read_paths::existing_regular_read_target(value, context.home_dir, context.cwd)
        // An absent database is created empty, which is the write `touch`
        // already proves, so it is screened as that write's target is.
        || super::safe_writes::creatable_target(value, context, false)
}

/// Characters that let a word in the statement mean something other than what
/// the scanner read.
///
/// SQLite treats a comment as whitespace, so `writefile/**/(...)` and a
/// `--` line between two keywords both hide the shape this screen matches on.
/// A quoted, backticked or bracketed name is still an identifier that can be
/// called, so `"writefile"(...)` reaches the same function with the quote
/// standing between the name and its argument list. A read that only names
/// plain identifiers and single-quoted text needs none of these, so their
/// presence refuses the proof rather than being parsed.
const OBSCURING: &[&str] = &["--", "/*", "*/", "\"", "`", "[", "]"];

/// One or more `SELECT` statements and no word that writes or reaches outside
/// the database. The words inside a single-quoted literal are text the query
/// compares against, so `like '%delete%'` is not a `DELETE`, and a `;` inside
/// one does not start a statement.
fn read_only_statement(statement: &str) -> bool {
    checked_statement_mask(statement, false).is_some()
}

fn checked_statement_mask(statement: &str, comparisons_only: bool) -> Option<Vec<String>> {
    if statement.contains('\0') {
        return None;
    }
    let mut statements = masked_statements(statement, comparisons_only)?;
    // One `;` may close the last statement; any other empty statement is
    // refused rather than read.
    if statements.len() > 1 && statements.last().is_some_and(|last| last.trim().is_empty()) {
        statements.pop();
    }
    statements
        .iter()
        .all(|text| read_only_select(text.trim()))
        .then_some(statements)
}

fn comparison_operand(prefix: &str) -> bool {
    let prefix = prefix.trim_ascii_end();
    // Read the entire operator. JSON extraction (-> and ->>) selects a
    // field by name, so its operand must stay visible like a column name.
    let start = prefix.trim_end_matches(['=', '!', '<', '>', '-']).len();
    if start < prefix.len() {
        return matches!(
            &prefix[start..],
            "=" | "==" | "!=" | "<>" | "<" | ">" | "<=" | ">="
        );
    }
    // LIKE can itself be an identifier. Require a simple predicate so
    // FROM like 'alias' and SELECT like 'alias' stay visible.
    let mut tokens = prefix.split_ascii_whitespace().rev();
    if !tokens
        .next()
        .is_some_and(|op| op.eq_ignore_ascii_case("like"))
    {
        return false;
    }
    let mut column = tokens.next();
    if column.is_some_and(|word| word.eq_ignore_ascii_case("not")) {
        column = tokens.next();
    }
    column.is_some_and(|name| {
        name.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
    }) && tokens.next().is_some_and(|word| {
        ["where", "and", "or", "on", "having"]
            .iter()
            .any(|keyword| word.eq_ignore_ascii_case(keyword))
    })
}

/// The statement text with the inside of every single-quoted literal blanked,
/// split at each `;` outside a literal. A doubled `''` closes and reopens the
/// literal, which leaves the same text blanked. `None` when a literal never
/// closes, or when one stands where a call's name would: SQLite does not call
/// a quoted name, so that shape is refused rather than reasoned about. A
/// literal that spells a file-reading table is refused as well, because
/// SQLite accepts a single-quoted table name: `FROM 'fsdir'` is the table.
fn masked_statements(text: &str, comparisons_only: bool) -> Option<Vec<String>> {
    let mut statements = Vec::new();
    let mut current = String::new();
    let mut literal = String::new();
    let mut quoted = false;
    let mut letters = text.chars();
    while let Some(letter) = letters.next() {
        if letter == '\'' {
            if quoted && names_a_table_function(&literal) {
                return None;
            }
            literal.clear();
            if comparisons_only
                && !quoted
                && !current.ends_with('\'')
                && !comparison_operand(&current)
            {
                return None;
            }
            quoted = !quoted;
            current.push('\'');
            if !quoted && letters.clone().find(|next| !next.is_whitespace()) == Some('(') {
                return None;
            }
        } else if quoted {
            literal.push(letter);
            current.push(' ');
        } else if letter == ';' {
            statements.push(std::mem::take(&mut current));
        } else {
            current.push(letter);
        }
    }
    if quoted {
        return None;
    }
    statements.push(current);
    Some(statements)
}

fn names_a_table_function(literal: &str) -> bool {
    let name = literal.trim().to_ascii_lowercase();
    super::sqlite_dot_reads::TABLE_FUNCTIONS.contains(&name.as_str())
}

/// One `SELECT` whose literals are already blanked.
fn read_only_select(text: &str) -> bool {
    if text.is_empty() {
        return false;
    }
    if OBSCURING.iter().any(|marker| text.contains(marker)) {
        return false;
    }
    let lowered = text.to_ascii_lowercase();
    let words = words(&lowered);
    if words.first().map(|word| word.name) == Some("pragma") {
        return reporting_pragma(&lowered);
    }
    if !matches!(words.first().map(|word| word.name), Some("select" | "with")) {
        return false;
    }
    words.iter().enumerate().all(|(index, word)| {
        if word.name == "replace" {
            // `replace(text, from, to)` is an ordinary string function; only
            // `REPLACE INTO` writes.
            return words.get(index + 1).map(|next| next.name) != Some("into");
        }
        !(WRITE_WORDS.contains(&word.name)
            || super::sqlite_dot_reads::TABLE_FUNCTIONS.contains(&word.name)
            || (word.called && super::sqlite_dot_reads::UNSAFE_FUNCTIONS.contains(&word.name)))
    })
}

/// Pragmas that only describe the schema. None of them has a setting form, so
/// with or without an argument they report and never change the database.
const REPORTING_PRAGMAS: &[&str] = &[
    "foreign_key_list",
    "index_info",
    "index_list",
    "index_xinfo",
    "table_info",
    "table_list",
    "table_xinfo",
];

/// `PRAGMA [schema.]name` or `PRAGMA [schema.]name(argument)` for a reporting
/// pragma, where the argument is one plain name or one blanked literal. The
/// `= value` form and every other pragma stay reviewed, since most pragmas
/// change a setting or the file when given a value.
fn reporting_pragma(lowered: &str) -> bool {
    let Some(rest) = lowered
        .strip_prefix("pragma")
        .filter(|rest| rest.starts_with(|letter: char| letter.is_ascii_whitespace()))
    else {
        return false;
    };
    let rest = rest.trim();
    let (name, argument) = match rest.split_once('(') {
        Some((name, tail)) => match tail.strip_suffix(')') {
            Some(argument) => (name.trim_end(), Some(argument.trim())),
            None => return false,
        },
        None => (rest, None),
    };
    let name = match name.split_once('.') {
        Some((schema, name)) if plain_name(schema) => name,
        Some(_) => return false,
        None => name,
    };
    REPORTING_PRAGMAS.contains(&name)
        && argument.is_none_or(|argument| plain_name(argument) || blank_literal(argument))
}

fn plain_name(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// A single-quoted literal whose inside the statement mask already blanked.
/// The mask keeps the doubled `''` that writes an apostrophe, so the inside is
/// spaces and pairs of quotes. A lone quote would close the literal, which
/// makes the text two literals rather than one.
fn blank_literal(text: &str) -> bool {
    text.len() >= 2
        && text.starts_with('\'')
        && text.ends_with('\'')
        && text[1..text.len() - 1]
            .split(' ')
            .all(|run| run.bytes().all(|byte| byte == b'\'') && run.len() % 2 == 0)
}

struct Word<'a> {
    name: &'a str,
    /// Whether the next character that is not a space opens an argument list.
    called: bool,
}

fn words(lowered: &str) -> Vec<Word<'_>> {
    let mut words = Vec::new();
    let mut rest = lowered;
    while let Some(start) =
        rest.find(|letter: char| letter.is_ascii_alphanumeric() || letter == '_')
    {
        let tail = &rest[start..];
        let end = tail
            .find(|letter: char| !letter.is_ascii_alphanumeric() && letter != '_')
            .unwrap_or(tail.len());
        words.push(Word {
            name: &tail[..end],
            called: tail[end..].trim_start().starts_with('('),
        });
        rest = &tail[end..];
    }
    words
}

/// Whether the account has no startup script for the CLI to run.
///
/// The shell's own `HOME` is checked too, because the CLI resolves the file
/// from the environment it is launched in rather than from the account. Since
/// 3.41.0 the CLI prefers `$XDG_CONFIG_HOME/sqlite3/sqliterc`, falling back to
/// `$HOME/.config/sqlite3/sqliterc`, and reads `~/.sqliterc` only when neither
/// exists, so every one of those paths has to be absent.
fn startup_file_absent(
    home_dir: Option<&str>,
    shell_home: Option<&std::ffi::OsStr>,
    xdg_config_home: Option<&std::ffi::OsStr>,
) -> bool {
    let Some(home) = home_dir.map(Path::new).filter(|home| home.is_absolute()) else {
        return false;
    };
    let configured = match xdg_config_home.filter(|value| !value.is_empty()) {
        Some(value) => {
            let directory = Path::new(value);
            directory.is_absolute() && absent_at(&directory.join("sqlite3").join("sqliterc"))
        }
        None => true,
    };
    configured
        && absent(home)
        && shell_home
            .filter(|value| !value.is_empty())
            .is_none_or(|shell| {
                let shell = Path::new(shell);
                shell.is_absolute() && absent(shell)
            })
}

fn absent(home: &Path) -> bool {
    absent_at(&home.join(".sqliterc"))
        && absent_at(&home.join(".config").join("sqlite3").join("sqliterc"))
}

fn absent_at(path: &Path) -> bool {
    matches!(
        std::fs::symlink_metadata(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    )
}

#[cfg(test)]
#[path = "sqlite_reads_tests.rs"]
mod tests;
