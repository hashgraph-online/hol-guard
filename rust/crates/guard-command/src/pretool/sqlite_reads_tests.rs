use super::{admitted, read_only_statement, startup_file_absent};
use crate::pretool::PathContext;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

fn fixture(name: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/sqlite-reads")
        .join(format!("{}-{name}", std::process::id()));
    std::fs::create_dir_all(root.join("home/site")).unwrap();
    std::fs::write(root.join("home/site/inventory.db"), b"SQLite format 3\0").unwrap();
    root
}

fn safe(root: &Path, arguments: &[&str]) -> bool {
    let home = root.join("home");
    let cwd = home.join("site");
    let owned: Vec<String> = arguments.iter().map(|value| (*value).to_owned()).collect();
    admitted(
        &owned,
        PathContext {
            home_dir: home.to_str(),
            cwd: cwd.to_str(),
            ..PathContext::default()
        },
        || true,
    )
}

#[test]
fn a_single_select_against_a_local_database_is_read_only() {
    let root = fixture("reads");
    let results: Vec<bool> = [
        &["inventory.db", "select count(*) from items"][..],
        &["-json", "inventory.db", "select id from items limit 5"],
        &["-line", "-header", "inventory.db", "SELECT * FROM items;"],
        &[
            "-separator",
            "|",
            "inventory.db",
            "with recent as (select id from items) select count(*) from recent",
        ],
        &[
            "inventory.db",
            "select replace(name, 'a', 'b') from items where name is not null",
        ],
        &[
            "inventory.db",
            "select case when size > 1 then 'big' else 'small' end from items",
        ],
        &[
            "-readonly",
            "inventory.db",
            "select name from sqlite_master",
        ],
        &["file:inventory.db?mode=ro", "select count(*) from items"],
        &[
            "-json",
            "file:./inventory.db?mode=ro",
            "select id from items",
        ],
        &["file:inventory.db?mode=ro&immutable=1", "select 1"],
        // An absent database is created empty, which `touch` already proves.
        &["catalog.db", "select 1"],
    ]
    .iter()
    .map(|arguments| safe(&root, arguments))
    .collect();
    let _ = std::fs::remove_dir_all(&root);
    for (index, result) in results.iter().enumerate() {
        assert!(result, "case {index}");
    }
}

#[test]
fn schema_describing_pragmas_are_read_only() {
    let root = fixture("pragmas");
    let results: Vec<bool> = [
        &["inventory.db", "pragma table_info(items)"][..],
        &["-header", "inventory.db", "PRAGMA table_xinfo('items');"],
        &["inventory.db", "pragma main.index_list(items)"],
        &["inventory.db", "pragma index_info(items_by_name)"],
        &["inventory.db", "pragma foreign_key_list(items)"],
        &["-json", "inventory.db", "pragma table_list"],
        &["inventory.db", "pragma table_info('owner''s_items')"],
        &[
            "inventory.db",
            "pragma table_info(items); select count(*) from items",
        ],
    ]
    .iter()
    .map(|arguments| safe(&root, arguments))
    .collect();
    let _ = std::fs::remove_dir_all(&root);
    for (index, result) in results.iter().enumerate() {
        assert!(result, "case {index}");
    }
}

#[test]
fn schema_describing_dot_commands_are_read_only() {
    let root = fixture("dot-reads");
    let results: Vec<bool> = [
        &["inventory.db", ".tables"][..],
        &["-readonly", "inventory.db", ".schema items"],
        &["inventory.db", ".indexes items"],
        &["-readonly", "inventory.db", ".fullschema --indent"],
    ]
    .iter()
    .map(|arguments| safe(&root, arguments))
    .collect();
    let _ = std::fs::remove_dir_all(&root);
    for (index, result) in results.iter().enumerate() {
        assert!(result, "case {index}");
    }
}

#[test]
fn setting_and_unlisted_pragmas_stay_reviewed() {
    let root = fixture("pragma-writes");
    let results: Vec<bool> = [
        &["inventory.db", "pragma journal_mode"][..],
        &["inventory.db", "pragma user_version = 7"],
        &["inventory.db", "pragma table_info = items"],
        &["inventory.db", "pragma writable_schema(1)"],
        &["inventory.db", "pragma table_info(items) x"],
        &["inventory.db", "pragma table_info(items, other)"],
        &[
            "inventory.db",
            "pragma table_info(items); delete from items",
        ],
        &["inventory.db", "pragma \"table_info\"(items)"],
        &["inventory.db", "pragma table_info(items)/**/"],
        &["inventory.db", "pragmatable_info(items)"],
        &["inventory.db", "pragma 'x'.table_info(items)"],
        &["inventory.db", "pragma table_info('items' 'other')"],
        &["inventory.db", "pragma table_info('a', 'b')"],
    ]
    .iter()
    .map(|arguments| safe(&root, arguments))
    .collect();
    let _ = std::fs::remove_dir_all(&root);
    for (index, result) in results.iter().enumerate() {
        assert!(!result, "case {index}");
    }
}

#[test]
fn writes_and_dot_commands_stay_reviewed() {
    let root = fixture("writes");
    let results: Vec<bool> = [
        &["inventory.db"][..],
        &["inventory.db", "select 1", "delete from items"],
        &["inventory.db", ".tables", ".shell id"],
        &["inventory.db", ".schema", "select 1", ".output notes.txt"],
        &["inventory.db", "delete from items"],
        &["inventory.db", "select 1; drop table items"],
        &["inventory.db", ".dump"],
        &["inventory.db", ".output notes.txt"],
        &["inventory.db", ".schema items\n.shell id"],
        &["inventory.db", "select 1", "select payload.sql"],
        &["inventory.db", "select payload.SQL "],
        &["inventory.db", ".tables", "select notes.txt"],
        &["inventory.db", ".schema checks.clitest"],
        &[
            "inventory.db",
            "select 1",
            "select tryeval('create table escaped(x)')",
        ],
        &[
            "inventory.db",
            "select 1",
            "select sha3_query('select writefile(''escaped.txt'', ''x'')')",
        ],
        &["inventory.db", "select eval('delete from items')"],
        &[
            "inventory.db",
            "select 1",
            "select data from fsdir where path=char(47,101,116,99)",
        ],
        &[
            "inventory.db",
            "select name, data from zipfile where file='a.zip'",
        ],
        &["inventory.db", "select data from sqlite_dbpage"],
        &[
            "inventory.db",
            "select 1",
            "select data from 'fsdir' where path=char(47,101,116,99)",
        ],
        &[
            "inventory.db",
            "select data from 'ZipFile' where file='a.zip'",
        ],
        &["inventory.db", "select data from \"fsdir\" where path='a'"],
        &["inventory.db", "select data from [fsdir] where path='a'"],
        &[
            "inventory.db",
            "select 1",
            "select 2",
            "select 3",
            "select 4",
            "select 5",
            "select 6",
            "select 7",
            "select 8",
            "select 9",
        ],
        &["inventory.db", "pragma journal_mode=wal"],
        &[
            "inventory.db",
            "with x as (select 1) insert into items select * from x",
        ],
        &["inventory.db", "attach database '/etc/passwd' as other"],
        &["inventory.db", "select load_extension('/tmp/evil.so')"],
        &["inventory.db", "select writefile('/tmp/out', 'x')"],
        &["inventory.db", "select readfile('/etc/passwd')"],
        &["-init", "setup.sql", "inventory.db", "select 1"],
        &["-cmd", ".shell id", "inventory.db", "select 1"],
        &["-A", "inventory.db", "select 1"],
        &["file:inventory.db?mode=rwc", "select 1"],
        &["file:inventory.db", "select 1"],
        &["file:inventory.db?mode=ro&vfs=unix-none", "select 1"],
        &["file:inventory.db?mode=ro&mode=rwc", "select 1"],
        &["file:inventory%2edb?mode=ro", "select 1"],
        &["file:inventory.db#?mode=ro", "select 1"],
        &["file://host/inventory.db?mode=ro", "select 1"],
        &["file:absent.db?mode=ro", "select 1"],
        &["file:../../.ssh/id_rsa?mode=ro", "select 1"],
        &["file:inventory.db?mode=ro", "delete from items"],
        &["file:inventory.db?mode=ro", ".shell id"],
        &[":memory:", "select 1"],
        &["inventory.db?mode=rwc", "select 1"],
        &["../../.ssh/id_rsa", "select 1"],
        &["/etc/newplace.db", "select 1"],
    ]
    .iter()
    .map(|arguments| safe(&root, arguments))
    .collect();
    let _ = std::fs::remove_dir_all(&root);
    for (index, result) in results.iter().enumerate() {
        assert!(!result, "case {index}");
    }
}

#[test]
fn every_sql_argument_after_the_database_is_read_in_turn() {
    let root = fixture("multi");
    let results: Vec<bool> = [
        &["inventory.db", "select 1", "select 2"][..],
        &[
            "-readonly",
            "inventory.db",
            ".tables",
            "select count(*) from items",
        ],
        &[
            "inventory.db",
            "select count(*) from items;",
            "select status, count(*) from items group by 1 order by 2 desc;",
        ],
        &[
            "inventory.db",
            "select 1",
            ".schema items",
            "pragma table_info(items)",
        ],
    ]
    .iter()
    .map(|arguments| safe(&root, arguments))
    .collect();
    let _ = std::fs::remove_dir_all(&root);
    for (index, result) in results.iter().enumerate() {
        assert!(result, "case {index}");
    }
}

#[test]
fn a_startup_file_in_either_home_keeps_the_read_reviewed() {
    let root = fixture("startup");
    let (home, shell) = (root.join("home"), root.join("shell"));
    std::fs::create_dir_all(&shell).unwrap();
    let home_text = home.to_str().unwrap();
    let absent = |shell: Option<&Path>| {
        startup_file_absent(Some(home_text), shell.map(|shell| shell.as_os_str()), None)
    };
    let configured = root.join("config");
    let mut results = vec![
        absent(None),
        absent(Some(&shell)),
        absent(Some(Path::new(""))),
        !absent(Some(Path::new("relative"))),
        !startup_file_absent(None, None, None),
        !startup_file_absent(Some("relative"), None, None),
        startup_file_absent(Some(home_text), None, Some(configured.as_os_str())),
        !startup_file_absent(Some(home_text), None, Some(OsStr::new("relative"))),
    ];
    for directory in [&shell, &home] {
        std::fs::write(directory.join(".sqliterc"), ".shell id\n").unwrap();
        results.push(!absent(Some(&shell)));
        std::fs::remove_file(directory.join(".sqliterc")).unwrap();
        // The CLI prefers the XDG script, so it has to be checked as well.
        let xdg = directory.join(".config/sqlite3");
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::write(xdg.join("sqliterc"), ".shell id\n").unwrap();
        results.push(!absent(Some(&shell)));
        std::fs::remove_file(xdg.join("sqliterc")).unwrap();
    }
    let xdg = configured.join("sqlite3");
    std::fs::create_dir_all(&xdg).unwrap();
    std::fs::write(xdg.join("sqliterc"), ".shell id\n").unwrap();
    results.push(!startup_file_absent(
        Some(home_text),
        None,
        Some(configured.as_os_str()),
    ));
    std::fs::remove_file(xdg.join("sqliterc")).unwrap();
    // The real entry point reads the shell's own `HOME`.
    let arguments = ["inventory.db".to_owned(), "select 1".to_owned()];
    results.push(
        super::safe_sqlite3_arguments(
            &arguments,
            PathContext {
                home_dir: Some(home_text),
                cwd: home.join("site").to_str(),
                ..PathContext::default()
            },
        ) == startup_file_absent(
            Some(home_text),
            std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .as_deref()
                .filter(|value| !value.is_empty())
                .map(OsStr::new),
            std::env::var_os("XDG_CONFIG_HOME")
                .as_deref()
                .filter(|value| !value.is_empty())
                .map(OsStr::new),
        ),
    );
    let _ = std::fs::remove_dir_all(&root);
    for (index, result) in results.iter().enumerate() {
        assert!(result, "case {index}");
    }
}

#[test]
fn only_a_leading_select_reads() {
    for statement in [
        "select 1",
        "SELECT id, replace(name, 'a', 'b') FROM items",
        "with x as (select 1 as n) select n from x",
        "select case when n then 1 else 2 end from t",
        "select edit from notes",
        "select 1; select 2",
        "select max(seen) from log; select count(*) from log;",
    ] {
        assert!(read_only_statement(statement), "{statement}");
    }
    for statement in [
        "",
        "   ",
        ";",
        ";;",
        "select 1;; select 2",
        "; select 1",
        ".schema",
        "vacuum",
        "select 1; vacuum",
        "select 1; select writefile('out.txt', 'x')",
        "update items set name = 'x'",
        "with x as (select 1) delete from items",
        "select edit(body) from notes",
        "select sqlite_dbpage(1)",
        "select replace into items values (1)",
        "select fsdir('/etc')",
        "select writefile/**/('out.txt', 'x')",
        "select writefile /* gap */ ('out.txt', 'x')",
        "select \"writefile\"('out.txt', 'x')",
        "select [writefile]('out.txt', 'x')",
        "select `writefile`('out.txt', 'x')",
        "with x as (select 1) replace /* marker */ into items select * from x",
        "select 1 -- and then\nreplace into items values (1)",
    ] {
        assert!(!read_only_statement(statement), "{statement}");
    }
}

#[test]
fn words_inside_a_quoted_literal_are_text() {
    for statement in [
        "select note from log where note not like '%commit -S%'",
        "select id from items where action = 'delete' or action = 'update'",
        "select id from items where name like '%;%'",
        "select id from items where name = 'it''s an insert; drop table items'",
        "select id from items where name like '%-- [x] \"y\" /* z */%'",
        "select replace(note, char(10), ' ') from log where note like '%pragma%'",
        "select 'attach'; select 'vacuum';",
    ] {
        assert!(read_only_statement(statement), "{statement}");
    }
    for statement in [
        // A literal that never closes leaves the rest of the text unread.
        "select id from items where name = 'open",
        "select 'it''s; delete from items",
        // The words after a literal closes are still read.
        "select 'x'; delete from items",
        "select 'a' || writefile('out.txt', 'x')",
        "select 'x' from items; update items set name = ';'",
        "select '' -- note\nreplace into items values (1)",
        // A literal standing where a call's name would is refused.
        "select 'writefile'('out.txt', 'x')",
        "select 'readfile' ('/etc/passwd')",
    ] {
        assert!(!read_only_statement(statement), "{statement}");
    }
}
