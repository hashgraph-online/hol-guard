#![cfg(unix)]
//! Moves the shell is told of in other words, and names that climb.

use super::overwrites_what_it_moved;

#[test]
fn a_move_is_found_however_the_shell_is_told_of_it() {
    let ws = crate::pretool::workspace_contained_tests::workspace("written-over-spelled", true);
    std::fs::write(ws.join("draft.txt"), "one\n").unwrap();
    std::fs::create_dir_all(ws.join("sub/deep")).unwrap();
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(ws.join("src/main.txt"), "three\n").unwrap();
    std::os::unix::fs::symlink("sub", ws.join("link")).unwrap();
    let both = "mv draft.txt spare.txt; printf x > spare.txt";
    let hops: String = (1..=40)
        .map(|number| {
            std::fs::create_dir_all(ws.join(format!("d{number}"))).unwrap();
            format!("cd d{number}; ")
        })
        .collect();
    let mut wrong = Vec::new();
    for (command, held) in [
        // The program's name, with its letters written out or in quotes.
        (
            "$'\\x6dv' draft.txt spare.txt; printf x > spare.txt".into(),
            true,
        ),
        (
            "$'\\155\\166' draft.txt spare.txt; printf x > spare.txt".into(),
            true,
        ),
        (
            "bash -c $'\\155\\166 draft.txt spare.txt; printf x > spare.txt'".into(),
            true,
        ),
        (
            "m\\v draft.txt spare.txt; printf x > spare.txt".into(),
            true,
        ),
        (
            "'mv' draft.txt spare.txt; printf x > spare.txt".into(),
            true,
        ),
        (
            "m\"\"v draft.txt spare.txt; printf x > sp\"are\".txt".into(),
            true,
        ),
        (
            "command -p mv draft.txt spare.txt; printf x > spare.txt".into(),
            true,
        ),
        (
            "timeout 5 mv draft.txt spare.txt; printf x > spare.txt".into(),
            true,
        ),
        (
            "env -u A mv draft.txt spare.txt; printf x > spare.txt".into(),
            true,
        ),
        (
            "mv src lib; env cd sub; printf x > lib/main.txt".into(),
            true,
        ),
        (format!("echo $(true)#a; {both}"), true),
        // Quotes inside a command that fills in a quoted word.
        (format!("printf %s \"$(printf %s \"a # \")\"; {both}"), true),
        (format!("printf %s \"`printf %s 'a # '`\"; {both}"), true),
        (format!("printf %s \"${{A:-\"a # \"}}\"; {both}"), true),
        (
            format!("printf %s \"$(printf %s \"$(printf \"a # \")\")\"; {both}"),
            true,
        ),
        (
            format!("printf %s \"$(case a in a) printf \"b # \";; esac)\"; {both}"),
            true,
        ),
        (format!("printf %s \"$(true # it's\n)\"; {both}"), true),
        // A path that climbs, or a folder left again.
        (
            "mv src lib; cd sub; printf x > ../lib/main.txt".into(),
            true,
        ),
        (
            "mv src lib; cd lib; cd ..; printf x > lib/main.txt".into(),
            true,
        ),
        (
            "mv src lib; cd sub/deep; printf x > ../../lib/main.txt".into(),
            true,
        ),
        (
            "mv src lib; cd sub; cd deep; cd ../..; printf x > lib/main.txt".into(),
            true,
        ),
        ("mv src lib; printf x > sub/../lib/main.txt".into(), true),
        (
            format!("mv src lib; printf x > {}/lib/main.txt", ws.display()),
            true,
        ),
        (
            format!("mv src lib; cd {}/lib; printf x > main.txt", ws.display()),
            true,
        ),
        ("mv draft.txt sub/; printf x > link/draft.txt".into(), true),
        (
            "mv src lib; cd lib; printf x > ../lib/main.txt".into(),
            true,
        ),
        // A `cd` or a move that may not run.
        (
            "mv src lib; false && cd sub; printf x > lib/main.txt".into(),
            true,
        ),
        (
            "mv src lib; false && mv lib final; printf x > lib/main.txt".into(),
            true,
        ),
        (
            "mv src lib; mv lib absent/final; printf x > lib/main.txt".into(),
            true,
        ),
        (
            "mv src lib; mv sub gone; cd sub; printf x > lib/main.txt".into(),
            true,
        ),
        // A move or a `cd` that fails, as in a folder that is locked, stops
        // nothing behind a `;`.
        (
            "mv draft.txt spare.txt; mv spare.txt sub/last.txt; printf x > spare.txt".into(),
            true,
        ),
        (
            "mv draft.txt spare.txt\nmv spare.txt sub/last.txt\nprintf x > spare.txt".into(),
            true,
        ),
        (
            "mv draft.txt spare.txt && ! mv spare.txt sub/last.txt && printf x > spare.txt".into(),
            true,
        ),
        (
            "mv draft.txt spare.txt; cd sub; printf x > spare.txt".into(),
            true,
        ),
        (
            "mv draft.txt spare.txt; cd sub < absent; printf x > spare.txt".into(),
            true,
        ),
        (
            "mv draft.txt spare.txt; mv spare.txt last.txt < absent; printf x > spare.txt".into(),
            true,
        ),
        // A shell that ends early, and well, before its last step.
        (
            "bash -c 'mv draft.txt spare.txt && exit 0 && mv spare.txt sub/last.txt' && printf x > spare.txt".into(),
            true,
        ),
        (
            "bash -c 'mv draft.txt spare.txt && mv spare.txt sub/last.txt' && printf x > fresh.txt".into(),
            false,
        ),
        // More folders than are followed.
        (format!("mv src lib; {hops}printf x > lib/main.txt"), true),
        ("mv src lib; cd d1; cd ../d2; printf x > fresh.txt".into(), false),
        // A move into the folder that an earlier one put there.
        (
            "mv src lib; mv draft.txt lib/; mv lib final; printf x > final/main.txt".into(),
            true,
        ),
        (
            "mv src lib && mv draft.txt lib && mv lib final && printf x > final/main.txt".into(),
            true,
        ),
        (
            "mv src lib; mv draft.txt lib/; mv lib final; printf x > final/new.txt".into(),
            false,
        ),
        // A line that goes on behind a backslash, but not out of a comment.
        (
            "m\\\nv draft.txt spare.txt; printf x > spare.txt".into(),
            true,
        ),
        (
            "mv draft.txt spare.txt; printf x > spa\\\nre.txt".into(),
            true,
        ),
        (
            "true # note \\\nmv draft.txt spare.txt; printf x > spare.txt".into(),
            true,
        ),
        (
            "true # note\\\nmv draft.txt spare.txt; printf x > spare.txt".into(),
            true,
        ),
        (
            "mv draft.txt spare.txt && \\\nprintf x > fresh.txt".into(),
            false,
        ),
        // The two characters that open such a word, on two lines.
        (
            "mv draft.txt spare.txt; printf x > $\\\n'\\x73pare.txt'".into(),
            true,
        ),
        (
            "mv draft.txt spare.txt; printf x > $\\\n\\\n'\\x73pare.txt'".into(),
            true,
        ),
        (
            "mv draft.txt spare.txt; printf x > $\\\n'\\x66resh.txt'".into(),
            false,
        ),
        // What moved into a folder goes along with it, and to a freed name.
        (
            "mv draft.txt sub/; mv sub last; printf x > last/draft.txt".into(),
            true,
        ),
        (
            "mv sub gone; mv src sub; printf x > sub/main.txt".into(),
            true,
        ),
        // Two names that are one file on many computers.
        ("mv draft.txt spare.txt; printf x > SPARE.txt".into(), true),
        // A file of the same name in another folder, or in a new one.
        ("mv src lib; cd sub; printf x > main.txt".into(), false),
        ("mv src lib && cd sub && printf x > main.txt".into(), false),
        (
            "mv src lib && mv lib final && mkdir lib && printf x > lib/main.txt".into(),
            false,
        ),
        (
            "mv src lib; mv lib final; printf x > final/main.txt".into(),
            true,
        ),
        (
            "mv draft.txt spare.txt && mv spare.txt last.txt && printf x > spare.txt".into(),
            false,
        ),
        (
            "mv draft.txt spare.txt && cd sub && printf x > spare.txt".into(),
            false,
        ),
        (
            "mv src lib; printf %s \"$(printf %s \"lib/main.txt\")\"".into(),
            false,
        ),
    ] {
        let quoted = command.replace('\'', "'\\''");
        for command in [format!("bash -c '{quoted}'"), command] {
            if overwrites_what_it_moved(&command, &ws) != held {
                wrong.push((command, held));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
