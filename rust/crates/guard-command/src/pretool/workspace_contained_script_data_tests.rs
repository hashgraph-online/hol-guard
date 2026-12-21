use super::input_sources;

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
