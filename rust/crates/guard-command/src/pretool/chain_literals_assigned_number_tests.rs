use super::number_one;

/// The chain with its number written in, when every use takes one.
fn read(command: &str) -> Option<String> {
    number_one(command).map(|inlined| inlined.text)
}

#[test]
fn a_counted_value_is_a_number_wherever_one_is_taken() {
    for (command, text) in [
        (
            "n=$(wc -l < a.txt); echo $((n-5))",
            "wc -l < a.txt; echo 12",
        ),
        (
            "N=$(wc -l < a.txt); echo $((N-5))",
            "wc -l < a.txt; echo 12",
        ),
        (
            "n=$(wc -l < a.txt); tail -n +$((n-5)) a.txt",
            "wc -l < a.txt; tail -n +12 a.txt",
        ),
        (
            "n=$(wc -l < a.txt); sed -n \"$((n-5)),${n}p\" a.txt",
            "wc -l < a.txt; sed -n \"12,12p\" a.txt",
        ),
        (
            "n=$(wc -l < a.txt); m=$((n+1)); echo \"${m} $((m+1))\"",
            "wc -l < a.txt; m=12; echo \"${m} $((m+1))\"",
        ),
        (
            "n=$(grep -c x a.txt); [ $n -gt 3 ] && echo $((n+1))",
            "grep -c x a.txt; [ 12 -gt 3 ] && echo 12",
        ),
    ] {
        assert_eq!(read(command).as_deref(), Some(text), "{command}");
    }
}

/// The name of the variable is also a letter of the date format and of the
/// unit printed behind the number. Neither reads it.
#[test]
fn text_that_spells_the_name_reads_nothing() {
    for command in [
        "s=$(date +%s); git status --short; echo \"took $(( $(date +%s) - s ))s\"",
        "s=$(date +%s); e=$(date +%s); echo \"took $((e-s))s\"",
    ] {
        assert!(read(command).is_some(), "{command}");
    }
}

/// Arithmetic runs a command a value names in a subscript, so a value that
/// can hold text never reaches one.
#[test]
fn a_value_that_can_hold_text_is_not_computed_with() {
    for command in [
        "n=$(cat a.txt); echo $((n-5))",
        "n=$(head -1 a.txt); echo $((n-5))",
        "n=$(git log -1 --format=%s); echo $((n-5))",
        "n=$(wc -l a.txt); echo $((n-5))",
        "n=$(grep x a.txt); echo $((n-5))",
        "n=$(date +%B); echo $((n-5))",
        "n=$(wc -l < a.txt); n=$(cat b.txt); echo $((n-5))",
        "n=$(wc -l < a.txt); read n < b.txt; echo $((n-5))",
        "n=$(wc -l < a.txt); echo $((a[n]))",
        "end=$(( $(cat a.txt) + 60 )); while [ $(date +%s) -lt $end ]; do sleep 5; done",
    ] {
        assert_eq!(read(command), None, "{command}");
    }
}

/// Where the number chooses what is acted on, or is changed, the chain keeps
/// its old reading.
#[test]
fn a_number_that_picks_a_target_is_not_read() {
    for command in [
        "n=$(wc -l < a.txt); kill $((n+1))",
        "n=$(wc -l < a.txt); m=$((n+1)); kill $m",
        "n=$(wc -l < a.txt); m=$((n+1)); kill ${m}",
        "n=$(wc -l < a.txt); m=$n; cat \"${m}\"",
        "n=$(wc -l < a.txt); m=$((n+1)); kill $((m+1))",
        "n=$(wc -l < a.txt); m=$((n+1)); cat ${m}.txt",
        "n=$(wc -l < a.txt); rm -rf notes$((n+1))",
        "n=$(wc -l < a.txt); echo $((n+1)) | xargs kill",
        "n=$(wc -l < a.txt); echo $((n++))",
        "n=$(wc -l < a.txt); echo $((n=5))",
        "n=$(wc -l < a.txt); sed -n \"${n}w out.txt\" a.txt",
        "n=$(wc -l < a.txt); sed -i \"${n}d\" a.txt",
    ] {
        assert_eq!(read(command), None, "{command}");
    }
}

/// A search prints a number for each match. Unquoted, `head -n $n` is then a
/// count and the names of files nobody judged.
#[test]
fn several_numbers_do_not_become_files() {
    let every = "k=$(grep -n x a.txt | cut -d: -f1)";
    let first = "k=$(grep -n x a.txt | head -1 | cut -d: -f1)";
    for step in [
        "head -n $k a.txt",
        "head -n${k} a.txt",
        "tail -n +$k a.txt",
        "m=$k; head -n $m a.txt",
    ] {
        assert_eq!(read(&format!("{every}; {step}")), None, "{step}");
        assert!(read(&format!("{first}; {step}")).is_some(), "{step}");
    }
    for command in [
        "k=$(grep -n x a.txt | head -2 | cut -d: -f1); head -n $k a.txt",
        "k=$(git rev-list --count --left-right main...HEAD); head -n $k a.txt",
        "k=$(git rev-list --count --le'ft'-right main...HEAD); head -n $k a.txt",
        "k=$(head -1 a.txt | awk '{print int($1)}' b.txt); head -n $k a.txt",
        "k=$(git rev-list --count --left-right main...HEAD | tr -d ' '); head -n $k a.txt",
        "k=$(git rev-list --count --cherry-mark main...HEAD); head -n $k a.txt",
        "k=$(awk '{print int($1)}' a.txt | tr -d ' '); head -n $k a.txt",
        "k=$(awk '{print int($1)}' a.txt); head -n $k a.txt",
        "k=$(awk '{ print int( $1 ) }' a.txt); head -n $k a.txt",
    ] {
        assert_eq!(read(command), None, "{command}");
    }
    for step in [
        "head -n \"$k\" a.txt",
        "tail -n +$((k+1)) a.txt",
        "sed -n \"${k}p\" a.txt",
        "echo $k",
    ] {
        assert!(read(&format!("{every}; {step}")).is_some(), "{step}");
    }
    assert!(read("k=$(grep -n -m 1 x a.txt | cut -d: -f1); head -n $k a.txt").is_some());
    for limits in ["-m1 -m2", "-m 1 -m 2", "-m2 -m1", "-m2"] {
        let command = format!("k=$(grep -n {limits} x a.txt | cut -d: -f1); head -n $k a.txt");
        assert!(read(&command).is_none(), "{command}");
    }
}
