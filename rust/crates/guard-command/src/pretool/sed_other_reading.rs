//! What a BSD `sed` would make of `sed -i SCRIPT FILE`.
//!
//! GNU `sed` edits `FILE`. BSD `sed` takes `SCRIPT` as the backup suffix and
//! `FILE` as its script. With no file left it stops before it edits anything,
//! but only after it has read that script, and a `w` in a script opens the
//! file it names as soon as it is read. Nothing in the command says which
//! `sed` a Windows shell finds, so the edit must be harmless either way.

/// Whether a BSD `sed` given these file operands changes nothing at all.
/// A second operand would be a file for the first one to edit.
pub(super) fn changes_nothing(operands: &[String]) -> bool {
    matches!(operands, [script] if !can_open_a_file(script))
}

/// Whether `script`, a file name, may hold a `w` command or an `s` command
/// with the `w` flag. Any other name is an error to `sed` or a command that
/// needs an input file. A name that could hold more than one command, or an
/// address before the first, is taken to hold one.
fn can_open_a_file(script: &str) -> bool {
    let script = script.trim_start();
    let mut letters = script.chars();
    let Some(first) = letters.next() else {
        return true;
    };
    script.contains([';', '{', '}', '!', '\\', '\n', '\r'])
        || first.is_ascii_digit()
        || matches!(first, 'w' | '/' | '$')
        || (first == 's' && substitution_can_write(letters.as_str()))
}

/// `rest` follows the `s`: a delimiter, two texts it ends, then the flags.
fn substitution_can_write(rest: &str) -> bool {
    let mut letters = rest.chars();
    let Some(delimiter) = letters.next() else {
        return false;
    };
    // Between brackets a delimiter ends nothing.
    if !delimiter.is_ascii() || rest.contains('[') {
        return true;
    }
    let Some(flags) = letters.as_str().splitn(3, delimiter).nth(2) else {
        return false;
    };
    flags.starts_with(|letter: char| {
        letter.is_whitespace() || letter.is_ascii_digit() || "gpiImMew".contains(letter)
    }) && flags.contains('w')
}

#[cfg(test)]
mod tests {
    use super::changes_nothing;

    fn words(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    #[test]
    fn an_ordinary_file_name_is_no_script_that_writes() {
        for name in [
            "src/a.ts",
            "src/parser/errors.rs",
            "src/views/window.ts",
            "server/worker.rs",
            "docs/guide.md",
            "README.md",
            "app/items/[slug]/page.tsx",
            "./web/page.html",
            "runtime/worker.py",
            "C:/work/project/web/a.ts",
            "tests/new words.txt",
        ] {
            assert!(changes_nothing(&words(&[name])), "{name}");
        }
    }

    #[test]
    fn a_file_name_that_opens_a_file_as_a_script_is_not_harmless() {
        for name in [
            "w/etc/notes",
            "w ../notes.txt",
            " w ../notes.txt",
            "web/page.html",
            "1w../notes",
            "$w../notes",
            "/one/w../notes",
            "\\,one,w../notes",
            "p;w ../notes",
            "{w ../notes",
            "!w ../notes",
            "p\nw ../notes",
            "s/a/b/w/notes",
            "s/a/b/gw ../notes",
            "s/a/b/ w ../notes",
            "s/a/b/2w ../notes",
            "s,a,b,w../notes",
            "s/[/]/b/w/notes",
            "",
        ] {
            assert!(!changes_nothing(&words(&[name])), "{name:?}");
        }
        assert!(!changes_nothing(&words(&["src/a.ts", "src/b.ts"])));
        assert!(!changes_nothing(&[]));
    }
}
