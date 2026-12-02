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
        "n=$(grep -n -m1 \"fn main\" src/main.rs | cut -d: -f1); sed -n \"${n},$((n+20))p\" src/main.rs",
        "n=$(grep -in main src/main.rs | head -n 1 | cut -d : -f 1); sed -n \"$((n-1)),$(($n+1))p\" src/main.rs",
        "n=$(cat src/main.rs | grep -n main | tail -1 | cut -d: -f1); echo $((${n}+1))",
        "n=$(grep -n main src/main.rs | head -1 | cut -d: -f1)\nsed -n \"$((n-3)),$((n+3))p\" src/main.rs",
        "n=$(wc -l src/main.rs); echo $((n)),$n",
        "n=$(wc -l src/main.rs); echo $((n>5?n:5)) $((n|1))",
        "n=$(grep -c TODO src/main.rs); echo \"$((n)) of $((n+1))\"",
        "n=$(ls src | wc -l); echo $((n+1))",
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
        // Bash evaluates the text a name holds, and a subscript in it such
        // as `a[$(id)]` runs a program the command never names. A value
        // that is not read here as a number keeps the evaluation failure.
        "n=$(cat a.txt); echo $((n))",
        "n=$(cat a.txt); echo $((n)) $((n+1))",
        "n=$(cat a.txt); echo $(($n+1))",
        "n=$(cat a.txt); echo $((${n}+1))",
        "n=$(head -1 a.txt); sed -n \"$((n-1)),$((n+1))p\" src/main.rs",
        // `grep` prints file names before the line number when it reads
        // more than one file, and a context line carries the line's text.
        "n=$(grep -rn main src | cut -d: -f1); echo $((n))",
        "n=$(grep -n main src/a.rs src/b.rs | cut -d: -f1); echo $((n))",
        "n=$(grep -n -A2 main src/main.rs | cut -d: -f1); echo $((n))",
        "n=$(grep -n main src/*.rs | cut -d: -f1); echo $((n))",
        "n=$(rg -n main src | cut -d: -f1); echo $((n))",
        "f=src/main.rs; n=$(grep -n main $f | cut -d: -f1); echo $((n))",
        "n=$(grep -n main src/main.rs | cut -d: -f2); echo $((n))",
    ] {
        let (action, code) = decision(&controls, command);
        assert!(
            action != "allow" && action != "review",
            "{command:?}: {action} {code}"
        );
    }
}

/// A name an arithmetic expansion reads hands its value to the program
/// around it, as `$n` does, so an external source that owns that program
/// still sees an argument it cannot read.
#[test]
fn a_name_read_through_arithmetic_records_the_program_that_receives_it() {
    let command = "n=$(wc -l src/main.rs); ticketctl show \"$((n)),$((n+1))\"";
    let bounded = super::bounded_substitutions(command)
        .or_else(|| super::reviewable_substitutions(command))
        .expect("the arithmetic is read");
    assert!(
        bounded.receivers.contains("ticketctl"),
        "{:?}",
        bounded.receivers
    );
}
