//! Option values a search compares names against and never opens.
//!
//! The reach check refuses any argument that runs through `.git`, since Git's
//! metadata belongs to `git` alone. `find . -not -path './.git/*'` and
//! `grep -r --exclude-dir=.git x .` name that directory only to leave it out of
//! the walk, so the value of a name test is skipped rather than read as a path.
//! `rg -g '!**/.git/**'` is the same: a glob starting with `!` only leaves out.

/// `find` tests whose next argument is a pattern matched against each name or
/// path the walk visits. None of them opens what the pattern names. A test
/// that does open its argument, such as `-newer` or `-fprint`, is not here.
const FIND_NAME_TESTS: &[&str] = &[
    "-name",
    "-iname",
    "-path",
    "-ipath",
    "-wholename",
    "-iwholename",
    "-regex",
    "-iregex",
];

/// `grep` options whose value is a glob matched against file or directory
/// names. Only the attached `--exclude-dir=VALUE` spelling is skipped: a
/// separated value can be taken by an earlier option instead, as in
/// `grep -e --exclude-dir .git/config`, where `.git/config` is a file grep
/// reads.
const GREP_NAME_GLOBS: &[&str] = &["--exclude", "--exclude-dir", "--include"];

/// `find` actions that run the words after them as a command of their own,
/// up to a `;`, or a `+` right after `{}`.
const FIND_EXEC_ACTIONS: &[&str] = &["-exec", "-execdir", "-ok", "-okdir"];

/// The arguments of a `name` segment that can name a path it opens: all of
/// them except a name test or name glob and its pattern. The command a
/// `find -exec` runs parses its own arguments, so inside it nothing is
/// skipped: in `find . -exec grep -e -name .git/HEAD \;` the `-name` is
/// grep's pattern and `.git/HEAD` a file grep reads. `search_fixed` says the
/// command sets no ripgrep config file, whose options `rg` would read first.
pub(super) fn opened<'a>(
    name: &'a str,
    arguments: &'a [String],
    executable: Option<&str>,
    search_fixed: bool,
) -> impl Iterator<Item = &'a str> + 'a {
    // An explicit path merely named rg does not prove ripgrep grammar.
    let left_out = if name == "rg" && executable == Some("rg") {
        crate::pretool::search::rg_excluding_words(arguments, search_fixed)
    } else {
        Vec::new()
    };
    let mut pattern_next = false;
    let mut exec = false;
    let mut previous = "";
    arguments
        .iter()
        .map(String::as_str)
        .enumerate()
        .filter(move |&(at, argument)| {
            if left_out.contains(&at) {
                return false;
            }
            if exec {
                exec = !(matches!(argument, ";" | "\\;") || (argument == "+" && previous == "{}"));
                previous = argument;
                return true;
            }
            if std::mem::take(&mut pattern_next) {
                return false;
            }
            if name == "find" && FIND_EXEC_ACTIONS.contains(&argument) {
                exec = true;
                previous = argument;
                return true;
            }
            if name == "find" && FIND_NAME_TESTS.contains(&argument) {
                pattern_next = true;
                return false;
            }
            !argument.split_once('=').is_some_and(|(option, _)| {
                matches!(name, "grep" | "egrep" | "fgrep") && GREP_NAME_GLOBS.contains(&option)
            })
        })
        .map(|(_, argument)| argument)
}

#[cfg(test)]
mod tests {
    fn read(name: &str, command: &[&str], search_fixed: bool) -> Vec<String> {
        let arguments: Vec<String> = command.iter().map(|word| (*word).to_owned()).collect();
        super::opened(name, &arguments, Some(name), search_fixed)
            .map(str::to_owned)
            .collect()
    }

    fn opened(name: &str, command: &[&str]) -> Vec<String> {
        read(name, command, true)
    }

    #[test]
    fn a_name_test_pattern_is_skipped() {
        let kept = opened("find", &[".", "-not", "-path", "./.git/*", "-type", "f"]);
        assert_eq!(kept, [".", "-not", "-type", "f"]);
        let kept = opened("grep", &["-rn", "--exclude-dir=.git", "x", "."]);
        assert_eq!(kept, ["-rn", "x", "."]);
    }

    /// `rg` opens nothing an excluding glob names. A glob that brings names in,
    /// a path, and a word another option already took are all still read.
    #[test]
    fn only_a_glob_that_leaves_names_out_is_skipped_for_ripgrep() {
        let git = "!**/.git/**";
        for arguments in [
            vec!["-n", "x", ".", "--glob", git],
            vec!["-n", "x", "-g", git, "."],
            vec!["--hidden", "-ng", git, "x"],
            vec!["--iglob=!**/.git/**", "x"],
            vec!["-g!**/.git/**", "x"],
            vec!["--files", "-g", "*.md", "-g", git],
            vec!["-e", "x", "-C", "2", "-g", git],
        ] {
            let explicit = [vec!["--no-config"], arguments.clone()].concat();
            for kept in [
                opened("rg", &arguments),
                opened("rg", &explicit),
                read("rg", &explicit, false),
            ] {
                assert!(!kept.iter().any(|word| word.contains(".git")), "{kept:?}");
            }
            // A config file the command sets could take the `-g` first.
            let kept = read("rg", &arguments, false);
            assert!(kept.iter().any(|word| word.contains(".git")), "{kept:?}");
        }
        for arguments in [
            vec!["--no-config", "-n", "x", "-g", "**/.git/**"],
            vec!["--no-config", "--glob=.git/config", "x"],
            vec!["--no-config", "x", ".git"],
            vec!["--no-config", "-e", "-g", "!a/.git/config"],
            vec!["--no-config", "-ne", "--glob", "!a/.git/config"],
            vec!["--no-config", "--regexp", "-g", "!a/.git/config"],
            vec!["--no-config", "x", "--", "-g", "!a/.git/config"],
            vec!["--no-config", "-r", "!a", "x", ".git/config"],
            vec![
                "--no-config",
                "--ignore-file",
                "-g",
                "!a/.git/config",
                "-e",
                "url",
            ],
            vec!["--no-config", "-d", "-g", "!a/.git/config", "-e", "url"],
            vec![
                "--no-config",
                "--unknown",
                "-g",
                "!a/.git/config",
                "-e",
                "url",
            ],
            vec!["--no-config", "-Zg", "!a/.git/config", "-e", "url"],
        ] {
            let kept = opened("rg", &arguments);
            assert!(kept.iter().any(|word| word.contains(".git")), "{kept:?}");
        }
        // A pattern that is spelled like the option turns no config file off.
        for arguments in [
            vec!["-e", "--no-config", "-g", "!a/.git/config"],
            vec!["--regexp", "--no-config", "-g", "!a/.git/config"],
            vec!["-n", "x", "-g", "!a/.git/config"],
        ] {
            let kept = read("rg", &arguments, false);
            assert!(kept.iter().any(|word| word.contains(".git")), "{kept:?}");
        }
        let explicit = ["--no-config", "-g", "!a/.git/config"].map(str::to_owned);
        assert!(
            super::opened("rg", &explicit, Some("./rg"), true).any(|word| word.contains(".git"))
        );
        // Another program's `-g` is its own.
        let kept = opened("cat", &["-g", "!a/.git/config"]);
        assert_eq!(kept.len(), 2);
    }

    #[test]
    fn an_exec_command_keeps_every_argument() {
        for terminator in [";", "\\;"] {
            let kept = opened(
                "find",
                &[".", "-exec", "grep", "-e", "-name", ".git/HEAD", terminator],
            );
            assert!(kept.iter().any(|word| word == ".git/HEAD"), "{terminator}");
        }
        // A `+` ends the command only right after `{}`.
        let kept = opened(
            "find",
            &[
                ".",
                "-exec",
                "grep",
                "-e",
                "+",
                "-name",
                ".git/HEAD",
                "{}",
                "+",
            ],
        );
        assert!(kept.iter().any(|word| word == ".git/HEAD"));
        // After the command ends, `find`'s own name tests are skipped again.
        let kept = opened(
            "find",
            &[".", "-execdir", "true", "{}", "+", "-path", "./.git/*"],
        );
        assert!(!kept.iter().any(|word| word == "./.git/*"));
    }
}
