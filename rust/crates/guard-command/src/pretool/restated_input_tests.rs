use super::*;

#[test]
fn a_kept_value_fed_to_a_filter_reads_as_a_pipe() {
    for (text, piped) in [
        (
            r#"o=$(cat a); grep -q ok <<<"$o" && echo yes"#,
            r#"o=$(cat a); printf '%s\n' "$o" | grep -q ok && echo yes"#,
        ),
        (r#"sort <<< "${o}""#, r#"printf '%s\n' "${o}" | sort"#),
        ("grep -c ok <<< $o", r#"printf '%s\n' "$o" | grep -c ok"#),
        (
            r#"if ! grep -q ok <<< "$o" 2>/dev/null; then echo no; fi"#,
            r#"if ! printf '%s\n' "$o" | grep -q ok 2>/dev/null; then echo no; fi"#,
        ),
        (
            r#"n=$(wc -l <<<"$o"); head -1 <<<"$p""#,
            r#"n=$(printf '%s\n' "$o" | wc -l); printf '%s\n' "$p" | head -1"#,
        ),
        (
            r#"grep -c src <<<"$(git log "$b" | tail -3)""#,
            r#"printf '%s\n' "$(git log "$b" | tail -3)" | grep -c src"#,
        ),
    ] {
        assert_eq!(here_strings_piped(text).as_deref(), Some(piped), "{text}");
    }
}

#[test]
fn other_here_strings_stay_as_written() {
    for text in [
        // Programs that run what they read, or keep it in this shell.
        r#"bash <<<"$o""#,
        r#"sh -s <<<"$o""#,
        r#"python3 <<<"$o""#,
        r#"python3 - <<<"$o""#,
        r#"xargs rm <<<"$o""#,
        r#"ssh web-1 <<<"$o""#,
        r#"tee f <<<"$o""#,
        r#"read -r a <<<"$o""#,
        r#"while read -r a; do echo x; done <<<"$o""#,
        r#"tools/grep x <<<"$o""#,
        r#"X=1 grep x <<<"$o""#,
        // The last of several inputs wins, which a pipe would not show.
        r#"grep x <<<"$o" <<<"$p""#,
        r#"grep x <<<"$o" < f"#,
        r#"grep x 3<<<"$o""#,
        // Words quoted in more than one piece, or that set a name.
        r#"grep x <<<"$o"' '"$p""#,
        r#"grep x <<<"${o:=a}""#,
        // Expansions that run, evaluate or change something.
        r#"sort <<<"${o@P}""#,
        r#"cat <<<~/$o"#,
        r#"cat <<<"$@""#,
        "cat <<<$@",
        r#"sort <<<${o@P}"#,
        r#"sort <<<"${o:1:n}""#,
        r#"sort <<<"${o[n]}""#,
        r#"sort <<<"${!o}""#,
        r#"sort <<<"$(echo "${o@P}")""#,
        "grep x <<<plain",
        r#"echo 'grep x <<<"$o"'"#,
        r#"<<<"$o" grep x"#,
        // `printf` would take over an output redirect ahead of the program.
        r#">out grep x <<<"$o""#,
        r#"echo a; 2>&1 >out grep x <<<"$o""#,
        r#"2>/dev/null grep x <<<"$o""#,
    ] {
        assert_eq!(here_strings_piped(text), None, "{text}");
    }
}
