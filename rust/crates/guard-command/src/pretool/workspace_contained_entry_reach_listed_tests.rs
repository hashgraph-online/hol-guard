//! The names a list hands to `xargs` are judged before the box is entered.
use super::super::super::super::{
    shapes_tests::prepares,
    tests::{decide, guard_home},
};
use super::{words, Split};
use crate::pretool::workspace_contained_tests::{host, workspace, CONTAINED};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

const LIST: &str = "notes/sources.txt";

/// A workspace with ordinary files, a name each screen withholds, and an
/// ordinary list.
fn listed_workspace(name: &str) -> PathBuf {
    let ws = workspace(name, true);
    for (path, text) in [
        ("docs/one.md", "retry once\n"),
        ("docs/two words.md", "retry twice\n"),
        ("src/a.txt", "a\n"),
        (".env", "MODE=synthetic\n"),
        ("docs/design/brand-github-token.txt", "synthetic\n"),
        ("node_modules/example-pkg/.npmrc", "synthetic\n"),
        (LIST, "docs/one.md\nsrc/a.txt\n"),
    ] {
        fs::create_dir_all(ws.join(path).parent().unwrap()).unwrap();
        fs::write(ws.join(path), text).unwrap();
    }
    let outside = ws.with_extension("outside");
    fs::write(&outside, "synthetic\n").unwrap();
    fs::hard_link(&outside, ws.join("notes/outside.txt")).unwrap();
    fs::hard_link(
        ws.join("node_modules/example-pkg/.npmrc"),
        ws.join("notes/package.txt"),
    )
    .unwrap();
    symlink(&outside, ws.join("notes/link.txt")).unwrap();
    ws
}

struct Homes {
    off: PathBuf,
    on: PathBuf,
}

impl Homes {
    fn new(name: &str) -> Self {
        Self {
            off: guard_home(&format!("{name}-off"), &[]),
            on: guard_home(&format!("{name}-on"), &["omp"]),
        }
    }

    /// The switch changes nothing for `command`: Guard's own stop stands.
    fn keeps(&self, ws: &Path, command: &str, held: &str) {
        let before = decide("omp", command, ws, &self.off);
        let after = decide("omp", command, ws, &self.on);
        assert_ne!(after.reason_code, CONTAINED, "{command} with {held:?}");
        assert_eq!(
            after.reason_code, before.reason_code,
            "{command} with {held:?}"
        );
        assert_eq!(
            after.minimum_action, before.minimum_action,
            "{command} with {held:?}"
        );
    }

    fn boxes(&self, ws: &Path, command: &str, held: &str) {
        let after = decide("omp", command, ws, &self.on);
        assert_eq!(after.reason_code, CONTAINED, "{command} with {held:?}");
    }
}

#[test]
fn a_list_naming_a_withheld_file_keeps_the_review() {
    let ws = listed_workspace("listed-withheld");
    let homes = Homes::new("listed-withheld");
    for held in [
        ".env\n",
        "docs/one.md\n.env\n",
        "docs/one.md .env",
        "docs/../.env\n",
        "'.env'\n",
        "\".e\"nv\n",
        "\\.env\n",
        "docs/design/brand-github-token.txt\n",
        "notes/outside.txt\n",
        "notes/package.txt\n",
        "notes/link.txt\n",
        "node_modules/example-pkg/.npmrc\n",
        "../listed-elsewhere/plan.md\n",
        "/Users/nobody/plan.md\n",
        "~/plan.md\n",
        "--files0-from=.env\n",
        "docs/*.md\n",
    ] {
        fs::write(ws.join(LIST), held).unwrap();
        for command in [
            "xargs cat < notes/sources.txt",
            "xargs wc -l < notes/sources.txt",
            "xargs -n 1 head -5 < notes/sources.txt",
            "xargs -L 1 cat < notes/sources.txt",
            "xargs grep -C 1 retry < notes/sources.txt",
        ] {
            homes.keeps(&ws, command, held);
        }
    }
}

#[test]
fn every_way_a_list_is_handed_on_is_judged() {
    let ws = listed_workspace("listed-ways");
    let homes = Homes::new("listed-ways");
    fs::write(ws.join(LIST), "docs/one.md\n.env\n").unwrap();
    for command in [
        "xargs -I{} cat {} < notes/sources.txt",
        "xargs -I{} cat docs/../{} < notes/sources.txt",
        "xargs cat 0< notes/sources.txt",
        "env xargs cat < notes/sources.txt",
        "{ xargs cat; } < notes/sources.txt",
        "true && xargs cat < notes/sources.txt",
        "for i in 1; do xargs cat < notes/sources.txt; done",
        "if true; then xargs cat < notes/sources.txt; fi",
        "echo ${X}; xargs cat < notes/sources.txt",
        "echo ${X}; cat notes/sources.txt | xargs cat",
        "cat notes/sources.txt | xargs cat",
        "cat < notes/sources.txt | xargs cat",
        "cat - < notes/sources.txt | xargs cat",
        "cat notes/sources.txt | sort | xargs cat",
        "head -5 notes/sources.txt | xargs cat",
        "sort -u notes/sources.txt | xargs cat",
        "grep -v zz notes/sources.txt | xargs cat",
        "rg -N '' notes/sources.txt | xargs cat",
        "cut -d: -f1 notes/sources.txt | xargs cat",
        "tr '\\n' '\\0' < notes/sources.txt | xargs -0 cat",
        "{ cat notes/sources.txt; } | xargs cat",
        "(cat notes/sources.txt) | xargs cat",
        "cat notes/sources.txt | { true; xargs cat; }",
        "for i in 1; do cat notes/sources.txt; done | xargs cat",
        "cat docs/one.md; xargs cat < notes/sources.txt",
        "xargs -a notes/sources.txt cat",
        "xargs --arg-file=notes/sources.txt cat",
        "cd notes && xargs cat < sources.txt",
        "while read -r f; do cat \"$f\"; done < notes/sources.txt",
    ] {
        homes.keeps(&ws, command, "docs/one.md\\n.env");
    }
}

/// `zsh` reads the pipe and the redirected file, one after the other.
#[test]
fn a_redirection_beside_the_pipe_does_not_hide_the_list() {
    let ws = listed_workspace("listed-twice");
    let homes = Homes::new("listed-twice");
    fs::write(ws.join(LIST), "docs/one.md\n.env\n").unwrap();
    for list in [
        "cat notes/sources.txt | xargs cat",
        "sort -u notes/sources.txt | xargs head -5",
        "cat notes/sources.txt | sort | xargs cat",
    ] {
        for other in [
            "</dev/null",
            "< /dev/null",
            "0</dev/null",
            "< docs/one.md",
            "<&-",
        ] {
            let command = format!("{list} {other}");
            homes.keeps(&ws, &command, "docs/one.md\\n.env");
            for shell in ["sh", "bash", "zsh", "/bin/zsh", "zsh -f"] {
                let nested = format!("{shell} -c '{command}'");
                homes.keeps(&ws, &nested, "docs/one.md\\n.env");
            }
        }
    }
    for command in [
        "cat notes/sources.txt | sort </dev/null | xargs cat",
        "cat notes/sources.txt | { xargs cat; } </dev/null",
        "cat docs/one.md | xargs cat < notes/sources.txt",
        "true && cat notes/sources.txt | xargs cat </dev/null",
    ] {
        homes.keeps(&ws, command, "docs/one.md\\n.env");
    }
}

#[test]
fn ordinary_names_beside_a_redirection_still_run_in_the_box() {
    if !host() {
        return;
    }
    let ws = listed_workspace("listed-twice-quiet");
    let homes = Homes::new("listed-twice-quiet");
    for command in [
        "cat notes/sources.txt | xargs cat </dev/null",
        "sort -u notes/sources.txt | xargs head -5 < /dev/null",
        "git ls-files | xargs wc -l </dev/null",
    ] {
        homes.boxes(&ws, command, "ordinary names");
    }
}

#[test]
fn a_list_that_cannot_be_read_keeps_the_review() {
    let ws = listed_workspace("listed-unread");
    let homes = Homes::new("listed-unread");
    let command = "xargs cat < notes/sources.txt";
    let long = "docs/one.md\n".repeat(super::MAX_LIST_BYTES / 8);
    let many = "docs\n".repeat(super::MAX_NAMES + 1);
    for held in [
        "docs/one.md 'src/a.txt\n",
        "docs/one.md\\",
        "docs/one.md\0src/a.txt\n",
        long.as_str(),
        many.as_str(),
    ] {
        fs::write(ws.join(LIST), held).unwrap();
        homes.keeps(&ws, command, &held[..held.len().min(40)]);
    }
    fs::write(ws.join(LIST), b"docs/\xff.md\n").unwrap();
    homes.keeps(&ws, command, "bytes that are not text");

    // The list is itself a link, or has a second name.
    fs::remove_file(ws.join(LIST)).unwrap();
    fs::write(ws.join("notes/real.txt"), "docs/one.md\n").unwrap();
    symlink("real.txt", ws.join(LIST)).unwrap();
    homes.keeps(&ws, command, "a link");
    fs::remove_file(ws.join(LIST)).unwrap();
    fs::hard_link(ws.join("notes/real.txt"), ws.join(LIST)).unwrap();
    homes.keeps(&ws, command, "a second name");
}

#[test]
fn a_list_the_command_changes_first_keeps_the_review() {
    let ws = listed_workspace("listed-changed");
    let homes = Homes::new("listed-changed");
    for command in [
        "echo .env > notes/sources.txt; xargs cat < notes/sources.txt",
        "cp src/a.txt notes/sources.txt && xargs cat < notes/sources.txt",
        "make list; xargs cat < notes/sources.txt",
    ] {
        homes.keeps(&ws, command, "an ordinary list");
    }
}

#[test]
fn a_list_of_ordinary_files_still_runs_in_the_box() {
    if !host() {
        return;
    }
    let ws = listed_workspace("listed-quiet");
    let homes = Homes::new("listed-quiet");
    for held in [
        "docs/one.md\nsrc/a.txt\n",
        "docs/one.md src/a.txt",
        "'docs/two words.md'\n",
        "docs/two\\ words.md\n",
        "docs/../src/a.txt\n",
        "docs/not-there.md\n",
        "",
    ] {
        fs::write(ws.join(LIST), held).unwrap();
        for command in [
            "xargs wc -l < notes/sources.txt",
            "xargs cat < notes/sources.txt",
            "xargs -n 1 head -5 < notes/sources.txt",
            "xargs grep -C 1 retry < notes/sources.txt",
            "cat notes/sources.txt | xargs cat",
            "sort -u notes/sources.txt | xargs wc -l",
        ] {
            homes.boxes(&ws, command, held);
        }
    }
    fs::write(ws.join(LIST), "docs/one.md\nsrc/a.txt\n").unwrap();
    for command in [
        "xargs -I{} cat {} < notes/sources.txt",
        "echo docs/one.md | xargs cat",
        "git ls-files | xargs wc -l",
        "rg -l retry docs | xargs wc -l",
    ] {
        homes.boxes(&ws, command, "ordinary names");
    }
}

/// The switch adds the box to what Guard reviews. A command the box already
/// ran is neither reviewed nor refused at launch, whatever its list names.
#[test]
fn a_command_boxed_with_the_switch_off_still_launches_with_it_on() {
    if !host() {
        return;
    }
    let ws = listed_workspace("listed-boxed-off");
    let homes = Homes::new("listed-boxed-off");
    fs::write(ws.join(LIST), "docs/one.md\n.env\n").unwrap();
    let feeds = [
        "echo docs/one.md src/a.txt",
        "printf 'docs/one.md\\n'",
        "cat notes/sources.txt",
        "sort notes/sources.txt",
        "head -5 notes/sources.txt",
        "ls docs",
        "git ls-files",
        "find docs -type f",
        "rg -l retry docs",
    ];
    let hands = [
        "xargs",
        "xargs cat",
        "xargs wc -l",
        "xargs -n1 head -5",
        "xargs grep -n retry",
        "xargs rg retry",
        "xargs touch",
        "xargs -I{} touch out-{}",
        "xargs mkdir -p",
        "xargs -I{} mkdir -p out/{}",
        "xargs cp -t out",
        "xargs -I{} cp {} out/",
        "xargs rm -f",
        "xargs echo",
        "xargs ls -la",
        "xargs file",
        "xargs sed -n 1p",
        "xargs sed -i s/a/b/",
        "xargs npx eslint",
        "xargs prettier --write",
        "xargs ruff check",
        "xargs python3 -m py_compile",
        "xargs git add",
        "xargs git log --oneline --",
        "xargs -d , cat",
        "xargs -E end cat",
        "xargs -n1 -P4 wc -l",
        "xargs --max-args 2 wc -l",
        "xargs -0 wc -l",
        "xargs -J % cat %",
        "xargs --unknown cat",
        "xargs sh -c 'cat \"$@\"' _",
    ];
    let mut commands: Vec<String> = feeds
        .iter()
        .flat_map(|feed| hands.iter().map(move |hand| format!("{feed} | {hand}")))
        .collect();
    commands.extend(
        hands
            .iter()
            .map(|hand| format!("{hand} < notes/sources.txt")),
    );
    let mut boxed = 0;
    let mut refused = Vec::new();
    for command in &commands {
        if decide("omp", command, &ws, &homes.off).reason_code != CONTAINED {
            continue;
        }
        boxed += 1;
        assert!(prepares(command, &ws, "/Users/nobody", false), "{command}");
        let on = decide("omp", command, &ws, &homes.on);
        if on.reason_code != CONTAINED || !prepares(command, &ws, "/Users/nobody", true) {
            refused.push(command);
        }
    }
    assert!(boxed > 0, "no command here is boxed with the switch off");
    assert!(refused.is_empty(), "of {boxed}: {refused:#?}");
    // By name: this hands the names to a program entry has no answer for.
    let listing = "git ls-files | xargs ls -la";
    let off = decide("omp", listing, &ws, &homes.off);
    assert_eq!(off.reason_code, CONTAINED);
    assert!(prepares(listing, &ws, "/Users/nobody", true));
}

/// The launch asks for the decision again, on the files as they are then.
#[test]
fn a_list_changed_after_the_decision_is_judged_again() {
    if !host() {
        return;
    }
    let ws = listed_workspace("listed-swapped");
    let homes = Homes::new("listed-swapped");
    for command in [
        "xargs cat < notes/sources.txt",
        "cat notes/sources.txt | xargs cat",
        "echo ${X}; xargs cat < notes/sources.txt",
    ] {
        fs::write(ws.join(LIST), "docs/one.md\n").unwrap();
        homes.boxes(&ws, command, "an ordinary list");
        fs::write(ws.join(LIST), "docs/one.md\n.env\n").unwrap();
        homes.keeps(&ws, command, "a changed list");
        fs::remove_file(ws.join(LIST)).unwrap();
        symlink("../docs/one.md", ws.join(LIST)).unwrap();
        homes.keeps(&ws, command, "a link in its place");
        fs::remove_file(ws.join(LIST)).unwrap();
    }
}

#[test]
fn names_are_split_as_xargs_splits_them() {
    let split = |text: &str| words(text);
    let names = |names: &[&str]| Some(names.iter().map(|name| (*name).to_owned()).collect());
    assert_eq!(split("a b\tc\n\nd"), names(&["a", "b", "c", "d"]));
    assert_eq!(split("'a b' \"c d\"e"), names(&["a b", "c de"]));
    assert_eq!(split("a\\ b \\'c"), names(&["a b", "'c"]));
    assert_eq!(split("''"), names(&[""]));
    assert_eq!(split(" \n"), names(&[]));
    for odd in ["'a", "\"a\nb\"", "a\\", "a\0b", "a\rb"] {
        assert_eq!(split(odd), None, "{odd:?}");
    }
    let read = |options: &[&str], text: &str| Split::read(options)?.names(text);
    assert_eq!(read(&["-0"], "a b\0c\n\0"), names(&["a b", "c\n"]));
    assert_eq!(read(&["-0r"], ""), names(&[]));
    assert_eq!(read(&["-I", "{}"], "  a b\n\nc\n"), names(&["a b", "c"]));
    assert_eq!(read(&["-I%"], "'a'\n"), None);
    assert_eq!(read(&["-n", "2", "-P4"], "a b"), names(&["a", "b"]));
    for unknown in [
        &["-a", "list"][..],
        &["-d", ","],
        &["-J", "%"],
        &["-E", "end"],
        &["--arg-file=list"],
        &["-n1", "-I{}"],
        &["-n"],
    ] {
        assert_eq!(read(unknown, "a"), None, "{unknown:?}");
    }
}
