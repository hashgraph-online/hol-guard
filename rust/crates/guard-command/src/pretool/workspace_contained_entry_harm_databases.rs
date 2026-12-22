//! A local database told to change what it holds, or given its statements
//! where they cannot be read (D5).

/// Words a statement that writes holds.
const WRITES: &[&str] = &[
    "alter", "attach", "create", "delete", "drop", "insert", "reindex", "replace", "truncate",
    "update", "vacuum",
];
/// Functions of the shell that write a file, start an editor or load code.
const CALLS: &[&str] = &["edit(", "load_extension(", "writefile("];
/// Settings that are read by naming a table or an index.
const READ_PRAGMAS: &[&str] = &[
    "foreign_key_check",
    "foreign_key_list",
    "index_info",
    "index_list",
    "index_xinfo",
    "integrity_check",
    "quick_check",
    "table_info",
    "table_list",
    "table_xinfo",
];

/// Whether `sqlite3` with `arguments` may change its database or more.
pub(super) fn changes(arguments: &[&str]) -> bool {
    let mut operands = Vec::new();
    let mut statements = Vec::new();
    let mut words = arguments.iter().copied();
    while let Some(word) = words.next() {
        let Some(option) = word.strip_prefix('-') else {
            operands.push(word);
            continue;
        };
        match option.trim_start_matches('-') {
            "cmd" => statements.extend(words.next()),
            // The file holds statements nobody reads here.
            "init" => return true,
            "separator" | "newline" | "nullvalue" | "mmap" | "maxsize" | "vfs" | "key"
            | "hexkey" | "textkey" | "heap" | "escape" => {
                words.next();
            }
            "lookaside" | "pagecache" => {
                words.nth(1);
            }
            _ => {}
        }
    }
    // Without statements it reads its input, and without a database that input
    // may open one.
    if operands.is_empty() {
        let tells = |word: &&str| matches!(*word, "-help" | "--help" | "-version" | "--version");
        return arguments.is_empty() || !arguments.iter().all(tells);
    }
    if operands.len() == 1 {
        return true;
    }
    statements.extend(&operands[1..]);
    statements.into_iter().any(writes)
}

fn writes(statement: &str) -> bool {
    let statement = statement.to_ascii_lowercase();
    let statement = statement.trim_start_matches(['"', '\'']);
    let compact: String = statement.split_whitespace().collect();
    statement
        .lines()
        .any(|line| line.trim_start().starts_with('.'))
        || statement
            .split(|c: char| !c.is_ascii_alphabetic())
            .any(|word| WRITES.contains(&word))
        || CALLS.iter().any(|call| compact.contains(call))
        || statement.split("pragma").skip(1).any(|setting| {
            let setting = setting.split(';').next().unwrap_or(setting);
            let name = setting.split(['(', '=']).next().unwrap_or(setting).trim();
            let name = name.rsplit('.').next().unwrap_or(name);
            setting.contains('=') || setting.contains('(') && !READ_PRAGMAS.contains(&name)
        })
}
