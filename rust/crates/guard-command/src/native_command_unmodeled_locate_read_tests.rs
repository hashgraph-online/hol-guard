//! Reading the lines around a located line: a line number kept from a search
//! and read back through arithmetic.

use super::tests::{controls, decision, github};

/// A line number a bounded substitution kept, read back through two or more
/// arithmetic expansions, reaches review like the same read with one.
#[test]
fn lines_read_around_a_located_line_reach_review() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "n=$(grep -n \"fn main\" src/main.rs | cut -d: -f1); sed -n \"$((n-5)),$((n+5))p\" src/main.rs",
        "f=$(rg -l \"fn main\" src | head -1); n=$(rg -n \"fn main\" $f | cut -d: -f1); sed -n \"$((n-5)),$((n+20))p\" $f",
        "f=src/main.rs; n=$(grep -n main $f | head -1 | cut -d: -f1); sed -n \"${n},$((n+20))p\" $f",
        "n=$(grep -n main src/main.rs | head -1 | cut -d: -f1)\nsed -n \"$((n-3)),$((n+3))p\" src/main.rs",
        "n=$(wc -l src/main.rs); echo $((n)),$n",
        "n=$(wc -l src/main.rs); echo $((n>5?n:5)) $((n|1))",
        "n=$(grep -c TODO src/main.rs); echo \"$((n)) of $((n+1))\"",
    ] {
        assert_eq!(decision(&controls, command).0, "review", "{command:?}");
    }
}

/// An arithmetic expansion standing where a program goes, glued to a
/// program's name, holding a substitution, or beside a value that runs as a
/// program keeps the evaluation failure, and a destructive step keeps its
/// block.
#[test]
fn arithmetic_that_could_name_or_feed_a_program_keeps_its_block() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "n=$(wc -l src/main.rs); $((n)) x",
        "n=$(wc -l src/main.rs); python$((n)) -c 1",
        "n=$(wc -l src/main.rs); echo $((n)) $(($(id -u)+1))",
        "n=$(cat a.txt); echo $((n)) $((n+1)); $n",
        "n=$(wc -l src/main.rs); echo $((n)) $((n)) | sh",
        "n=$(wc -l src/main.rs); sed -n \"$((n)),$((n+1))p\" src/main.rs | bash",
        "n=$(wc -l src/main.rs); echo $((n)) $((n)); rm -rf ~/notes",
    ] {
        let (action, code) = decision(&controls, command);
        assert!(
            action != "allow" && action != "review",
            "{command:?}: {action} {code}"
        );
    }
}
