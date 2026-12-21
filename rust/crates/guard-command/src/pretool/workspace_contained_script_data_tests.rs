use super::{input_sources, simple_commands};

#[test]
fn only_plain_standard_input_redirects_are_sources() {
    assert_eq!(input_sources("python3 x.py < /s/in.txt"), ["/s/in.txt"]);
    assert_eq!(input_sources("python3 x.py </s/in.txt"), ["/s/in.txt"]);
    assert_eq!(input_sources("python3 x.py 0< '/s/in.txt'"), ["/s/in.txt"]);
    for text in [
        "python3 x.py << EOF",
        "python3 x.py <<< /s/in.txt",
        "python3 x.py <(cat /s/in.txt)",
        "python3 x.py <&3",
        "python3 x.py <> /s/in.txt",
        "python3 x.py > /s/in.txt",
        // Redirect text inside a quoted argument is not shell syntax.
        "python3 x.py 'a < /s/in.txt'",
        "python3 x.py \"<\" /s/in.txt",
    ] {
        assert!(input_sources(text).is_empty(), "{text}");
    }
}

#[test]
fn a_source_the_command_also_writes_is_not_a_source() {
    assert!(input_sources("python3 x.py < /s/in.txt > /s/in.txt").is_empty());
    assert!(input_sources("python3 x.py < /s/in.txt 2>>/s/in.txt").is_empty());
    assert_eq!(
        input_sources("python3 x.py < /s/in.txt > /s/out.txt"),
        ["/s/in.txt"]
    );
}

#[test]
fn simple_commands_split_at_list_and_pipe_operators_only() {
    assert_eq!(
        simple_commands("python3 x.py < /s/a 2>&1 | head; wc -l <&3 && echo 'a;b'"),
        [
            "python3 x.py < /s/a 2>&1 ",
            " head",
            " wc -l <&3 ",
            "",
            " echo 'a;b'"
        ]
    );
}
