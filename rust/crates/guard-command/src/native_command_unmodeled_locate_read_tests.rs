//! Reading the lines around a located line: a line number kept from a search
//! and read back through arithmetic.

use super::tests::{controls, decision, github};

/// A line number a bounded substitution kept, read back through two or more
/// arithmetic expansions, is allowed or reaches review, never a block.
#[test]
fn lines_read_around_a_located_line_reach_review() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "n=$(grep -n \"fn main\" src/main.rs | cut -d: -f1); sed -n \"$((n-5)),$((n+5))p\" src/main.rs",
        "n=$(grep -n -m1 \"fn main\" src/main.rs | cut -d: -f1); sed -n \"${n},$((n+20))p\" src/main.rs",
        "n=$(grep -in main src/main.rs | head -n 1 | cut -d : -f 1); sed -n \"$((n-1)),$(($n+1))p\" src/main.rs",
        "n=$(cat src/main.rs | grep -n main | tail -1 | cut -d: -f1); echo $((${n}+1))",
        "n=$(grep -n main src/main.rs | head -1 | cut -d: -f1)\nsed -n \"$((n-3)),$((n+3))p\" src/main.rs",
        "n=$(cat src/main.rs | wc -l); echo $((n)),$n",
        "n=$(cat src/main.rs | wc -l); echo $((n>5?n:5)) $((n|1))",
        "n=$(grep -c TODO src/main.rs); echo \"$((n)) of $((n+1))\"",
        "n=$(ls src | wc -l); echo $((n+1))",
        "n=$(git rev-list --count HEAD); echo $((n+1))",
        "n=$(git rev-list --count main..HEAD); echo \"$((n)) ahead\"",
        "n=\"$(nproc)\"; echo $((n+1))",
        "n=$(cat src/main.rs | wc -l); echo $((n)) $(($(id -u)+1))",
    ] {
        let action = decision(&controls, command).0;
        assert!(matches!(action.as_str(), "allow" | "review"), "{command:?}: {action}");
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
        "n=$(cat src/main.rs | wc -l); $((n)) x",
        "n=$(cat src/main.rs | wc -l); python$((n)) -c 1",
        "n=$(cat src/main.rs | wc -l); kill $((n)) $(($(id -u)+1))",
        "n=$(cat a.txt); echo $((n)) $((n+1)); $n",
        "n=$(cat src/main.rs | wc -l); echo $((n)) $((n)) | sh",
        "n=$(cat src/main.rs | wc -l); sed -n \"$((n)),$((n+1))p\" src/main.rs | bash",
        "n=$(cat src/main.rs | wc -l); echo $((n)) $((n)); rm -rf ~/notes",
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
        "f=$1; n=$(grep -n main $f | cut -d: -f1); echo $((n))",
        "f=src/main.rs; n=$(grep -n main $f | cut -d: -f1); echo $((n))",
        "n=$(grep -n main src/main.rs | cut -d: -f2); echo $((n))",
        // `wc` reads a word starting with `+` as a file name, and its output
        // then carries that name.
        "n=$(wc -l +payload); echo $((n))",
        "n=$(wc -l src/main.rs); echo $((n))",
        "n=$(cat src/main.rs | wc -l -c); echo $((n))",
        // A name that holds another name's text evaluates that text too.
        "m=$(cat a.txt); n=m; echo $((n))",
        "m=$(cat a.txt); n=m; echo $((n)) $((n+1))",
        // A value read without a substitution is no number either.
        "n=$(cat src/main.rs | wc -l); read n < a.txt; echo $((n))",
        "for n in $(cat a.txt); do echo $((n)); done",
        // A number with text after it is no number: Bash evaluates the
        // whole value.
        "m=$(cat a.txt); n=$((1))$m; echo $((n))",
        "m=$(cat a.txt); n=$(nproc)${m}; echo $((n))",
        "b=$(cat f); n=$(cat src/main.rs | wc -l)+b; echo $((n))",
        "b=$(cat f); n=$((1))+b; echo $((n))",
        "b=$(cat f); n=5\"+b\"; echo $((n))",
        "b=$(cat f); n=\"5\"+b; echo $((n))",
        "b=$(cat f); n=x$(nproc); echo $((n))",
        // `(( ))`, `let` and `$[ ]` evaluate the same way.
        "n=$(cat a.txt); (( n+1 )); echo done",
        "n=$(cat a.txt); let m=n+1; echo $m",
        "n=$(cat a.txt); echo $[n+1]",
        "n=$(cat src/main.rs | wc -l); read n < a.txt; (( n )) && echo $((n))",
        // A name the command never binds holds text the shell or the caller
        // set, and a name read before its binding holds that text too.
        "k=$(nproc); echo $((n)),$((n+1))",
        "k=$(nproc); read < a.txt; echo $((REPLY)) $((REPLY+1))",
        "k=$(nproc); mapfile < a.txt; echo $((MAPFILE)) $((MAPFILE+1))",
        "k=$(nproc); echo $((n)); n=5; echo $((n+1))",
        "k=$(nproc); (( n+1 )); n=$(nproc); echo $((n))",
        // A number assigned earlier proves nothing when the shell sets the
        // name again itself, or when the assignment may not run here: a
        // prefix of one command, a child shell, or a branch.
        "k=$(nproc); REPLY=5; read < a.txt; echo $((REPLY)) $((REPLY+1))",
        "k=$(nproc); MAPFILE=5; mapfile < a.txt; echo $((MAPFILE))",
        "k=$(nproc); OPTARG=1; getopts a: o; echo $((OPTARG))",
        "k=$(nproc); n=5 true; echo $((n)) $((n+1))",
        "k=$(nproc); (n=5); echo $((n)) $((n+1))",
        "k=$(nproc); n=5 & echo $((n)) $((n+1))",
        "k=$(nproc); false && n=5; echo $((n)) $((n+1))",
        "k=$(nproc); if false; then :; n=5; fi; echo $((n)) $((n+1))",
        "k=$(nproc); case x in y) :; n=5; :;; esac; echo $((n))",
        "k=$(nproc); f() { :; n=5; }; echo $((n)) $((n+1))",
        "k=$(nproc); false && (( n=5 )); echo $((n)) $((n+1))",
        "k=$(nproc); echo \"$(n=5)\"; echo $((n))",
    ] {
        let (action, code) = decision(&controls, command);
        assert!(
            action != "allow" && action != "review",
            "{command:?}: {action} {code}"
        );
    }
    // With no substitution the read value never reaches this reader, and the
    // whole command stays behind the ordinary review.
    let (action, code) = decision(&controls, "read n < a.txt; echo $((n))");
    assert_ne!(action, "allow", "{code}");
}

/// A name an arithmetic expansion reads hands its value to the program
/// around it, as `$n` does, so an external source that owns that program
/// still sees an argument it cannot read.
#[test]
fn a_name_read_through_arithmetic_records_the_program_that_receives_it() {
    let command = "n=$(cat src/main.rs | wc -l); ticketctl show \"$((n)),$((n+1))\"";
    let bounded = super::bounded_substitutions(command)
        .or_else(|| super::reviewable_substitutions(command))
        .expect("the arithmetic is read");
    assert!(
        bounded.receivers.contains("ticketctl"),
        "{:?}",
        bounded.receivers
    );
}
