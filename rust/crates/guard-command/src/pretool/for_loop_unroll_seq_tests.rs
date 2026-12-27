use super::seq_words;

#[test]
fn a_rising_seq_reads_as_its_numbers() {
    for (text, numbers, length) in [
        ("$(seq 3)", vec!["1", "2", "3"], 8),
        ("$(seq 2 4); do", vec!["2", "3", "4"], 10),
        ("$(seq 0 5 10) x", vec!["0", "5", "10"], 13),
        ("$(seq  1   2 )", vec!["1", "2"], 14),
    ] {
        let (words, consumed) = seq_words(text, 32).unwrap_or_else(|| panic!("{text}"));
        assert_eq!(words, numbers, "{text}");
        assert_eq!(consumed, length, "{text}");
    }
}

#[test]
fn a_long_seq_stops_one_past_the_limit() {
    let (words, _) = seq_words("$(seq 1 135)", 32).expect("seq");
    assert_eq!(words.len(), 33);
}

#[test]
fn anything_else_inside_the_parentheses_is_not_read() {
    for text in [
        "$(seq 3 1)",
        "$(seq 0)",
        "$(seq 1 0 5)",
        "$(seq -w 1 10)",
        "$(seq -s , 1 3)",
        "$(seq 01 3)",
        "$(seq 1.5 3)",
        "$(seq +1 3)",
        "$(seq 1 3; rm -rf x)",
        "$(seq 1 3 | head)",
        "$(seq 1 $N)",
        "$(seq 1\n3)",
        "$(seq 1 2 3 4)",
        "$(seq 1 1234567)",
        "$(seq 1 3)x",
        "$(seq 1 3)$(rm x)",
        "$(seq)",
        "$(sequence 1 3)",
        "$(seq 1 3",
    ] {
        assert_eq!(seq_words(text, 32), None, "{text:?}");
    }
}
