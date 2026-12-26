//! A command that names a live root by an absolute path cannot be moved into
//! the Windows box's layer (ADR 0031, section 3).
use guard_command::box_layer_paths::{box_path_outside_layer, BOX_PATH_OUTSIDE_LAYER};
use guard_command::command_model::parse_shell_command;

const ROOTS: &[&str] = &[r"C:\work\shop app", r"\\?\C:\work\shop"];
const HOME: &str = r"C:\people\sam";

fn outside_in(command: &str, dialect: &str, cwd: &str) -> bool {
    let parsed = parse_shell_command(command, None, None, dialect, "shell_string", "test", true);
    match box_path_outside_layer(&parsed, ROOTS, cwd, Some(HOME)) {
        Some(reason) => {
            assert_eq!(reason, BOX_PATH_OUTSIDE_LAYER);
            true
        }
        None => false,
    }
}

fn outside(command: &str) -> bool {
    outside_in(command, "posix", r"C:\work\shop\web")
}

#[test]
fn a_path_under_a_live_root_is_found_in_every_spelling() {
    for command in [
        r"cat C:\work\shop\a.txt",
        r"cat 'C:\work\shop\a.txt'",
        r"cat c:/WORK/Shop/a.txt",
        "cat C:/work/shop",
        r#"cat C:/wo"rk"/shop/a.txt"#,
        "cat C:/work//./shop/a.txt",
        "cat C:/work/shop./a.txt",
        r#"cat "C:/work/shop app/a.txt""#,
        "cat /c/work/shop/a.txt",
        "cat /cygdrive/c/work/shop/a.txt",
        "cat /mnt/c/work/shop/a.txt",
        "cat file:///C:/work/shop/a.txt",
        r"cat '\\?\C:\work\shop\a.txt'",
        r"cat '\\.\C:\work\shop\a.txt'",
        r"cat '\\localhost\c$\work\shop\a.txt'",
        "echo x > C:/work/shop/a.txt",
        "echo x >C:/work/shop/a.txt",
        "tool --out=C:/work/shop/a.txt",
        "cc -IC:/work/shop/include a.c",
        "cc -I/c/work/shop/include a.c",
        "OUT=C:/work/shop make",
        "echo $(cat C:/work/shop/a.txt)",
        "bash -c 'cat C:/work/shop/a.txt'",
        r#"python -c "open('C:\\work\\shop\\a.txt')""#,
        "cat <<EOF\nC:/work/shop/a.txt\nEOF",
        "npm test && cat C:/work/shop/a.txt",
    ] {
        assert!(outside(command), "{command}");
    }
}

#[test]
fn a_path_that_cannot_be_told_apart_from_a_live_root_is_treated_as_one() {
    for command in [
        "cat C:/tools/../work/shop/a.txt",
        "cat C:/WORK~1/shop/a.txt",
        "cat C:/wor*/shop/a.txt",
        "cat C:/$DIR/shop/a.txt",
        "cat C:/{work,other}/shop/a.txt",
        r"cat $'\x43:/work/shop/a.txt'",
        "cat C:a.txt",
        r"cat '\\server\share\a.txt'",
        "cmd /d a.bat",
        "powershell -File a.ps1",
        "/c/tools/pwsh.exe -File a.ps1",
        "cat 'unterminated",
    ] {
        assert!(outside(command), "{command}");
    }
}

#[test]
fn a_directory_above_a_live_root_is_treated_as_one() {
    for command in [
        "find C:/work -name a.txt",
        "find C:/ -name a.txt",
        "find /c -name a.txt",
        "find / -name a.txt",
        "cat ../../a.txt",
        "cat sub/../../../a.txt",
        "cd .. && cat ../a.txt",
        "tool --out=../../a.txt",
        "cc -I../../include a.c",
        "echo x > ../../a.txt",
    ] {
        assert!(outside(command), "{command}");
    }
}

#[test]
fn another_shell_grammar_is_never_read() {
    for dialect in ["cmd", "powershell"] {
        assert!(outside_in("echo hello", dialect, r"C:\work\shop"));
    }
}

#[test]
fn a_working_directory_outside_every_root_is_not_in_the_layer() {
    assert!(outside_in("echo hello", "posix", r"C:\work\shopping"));
    assert!(!outside_in("echo hello", "posix", r"C:\work\shop"));
}

#[test]
fn a_home_path_counts_when_it_leads_to_a_live_root() {
    let parsed = |command: &str| {
        parse_shell_command(command, None, None, "posix", "shell_string", "test", true)
    };
    let root = r"C:\people\sam\shop";
    for command in ["cat ~/shop/a.txt", "cat $HOME/shop/a.txt", "ls ~"] {
        let command = parsed(command);
        assert!(box_path_outside_layer(&command, &[root], root, Some(HOME)).is_some());
        assert!(box_path_outside_layer(&command, &[root], root, None).is_some());
    }
    let sibling = parsed("cat ~/other/a.txt");
    assert!(box_path_outside_layer(&sibling, &[root], root, Some(HOME)).is_none());
}

#[test]
fn ordinary_commands_stay_in_the_layer() {
    for command in [
        "npm test",
        "cat a.txt sub/b.txt ./c.txt",
        "cat ../a.txt",
        "echo x > ../a.txt",
        "git log main.. --oneline",
        "git diff main..topic",
        "ls src/c/",
        "ffmpeg -i a.mov -c:v copy b.mp4",
        "curl https://example.test/c/items",
        "grep -rn '// note' src",
        "sed -i 's/a/b/' a.txt",
        "make && ./run --level=3",
        // Absolute, and outside every root: it resolves as it does today.
        "cat C:/work/shopping/a.txt",
        "cat C:/work/shop.old/a.txt",
        "cat C:/tools/a.txt",
        "cat D:/work/shop/a.txt",
        "/usr/bin/env node a.js",
    ] {
        assert!(!outside(command), "{command}");
    }
}
