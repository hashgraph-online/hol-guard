use super::may_become_an_option;

fn refused(program: &str, text: &str) -> bool {
    let model = crate::parse_command(&crate::CommandModelRequestV1 {
        command: text.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "guard-shell".to_owned(),
    })
    .unwrap();
    model.segments.iter().any(|segment| {
        segment
            .text
            .split_whitespace()
            .any(|word| word.ends_with(program))
            && may_become_an_option(program, &model.normalized_text, segment)
    })
}

#[test]
fn a_word_the_shell_may_turn_into_an_option_is_refused() {
    for (program, text) in [
        ("awk", "awk ?f payload.awk"),
        ("awk", "awk *f payload.awk"),
        ("awk", "awk [-]f payload.awk"),
        ("awk", "awk ''?f payload.awk"),
        ("awk", "awk * notes"),
        ("awk", "awk {-f,payload.awk}"),
        ("awk", "awk -F , ?f payload.awk"),
        ("awk", "awk $x payload.awk"),
        ("awk", "awk \"$x\" payload.awk"),
        ("awk", "x=-f; awk \"$x\" payload.awk"),
        ("awk", "x=-f; awk \"${x}\" payload.awk"),
        ("awk", "x='-f'; awk -F , \"$x\" payload.awk"),
        ("awk", "x=a; x=-f; awk \"$x\" payload.awk"),
        ("awk", "x=a; read -r x; awk \"$x\" payload.awk"),
        ("awk", "x=a; printf -vx -- -f; awk \"$x\" x.awk"),
        ("awk", "x=a; read \"x\"; awk \"$x\" x.awk"),
        ("awk", "x=$y; awk \"$x\" payload.awk"),
        ("awk", "command awk ?f payload.awk"),
        ("awk", "ls; awk ?f payload.awk"),
        ("rg", "rg ?-pre x"),
        ("rg", "rg -n ?-pre x"),
        ("rg", "rg [-]-pre x"),
        ("rg", "rg foo ?-pre=x"),
        ("rg", "rg {--pre,sh} x"),
        ("rg", "rg foo {--pre,sh}"),
        ("rg", "rg -tg ?-pre x"),
        ("rg", "rg -ng *.ts ?-pre x"),
        ("rg", "ls | rg ?-pre"),
        ("rg", "x=--pre; rg $x sh"),
        ("rg", "x='--pre'; rg $x sh"),
        ("rg", "x=--pre=./r; rg \"$x\" a src"),
        ("fd", "x=-x; fd \"$x\" rm"),
        ("fd", "fd ?x rm"),
        ("fd", "fd {-x,rm}"),
    ] {
        assert!(refused(program, text), "{text}");
    }
}

#[test]
fn ordinary_words_are_left_alone() {
    for (program, text) in [
        ("awk", "awk '{print $1}' src/one.ts"),
        ("rg", "rg -ng *.ts host src"),
        ("awk", "awk '?f' payload.awk"),
        ("awk", "awk '$1' src/one.ts"),
        ("awk", "p='{print $1}'; awk \"$p\" src/one.ts"),
        ("awk", "p='{print $1}'; awk \"$p\" p.txt src/p"),
        ("awk", "mkdir -p out; p='{print}'; awk \"$p\" a.txt"),
        ("awk", "awk {print} src/one.ts"),
        ("awk", "awk NR==5 src/one.ts"),
        ("awk", "awk \"NR==$n\" src/one.ts"),
        ("awk", "awk -v n=$n 'NR==n' src/one.ts"),
        ("awk", "awk -F $'\\t' '{print $1}' src/one.ts"),
        ("awk", "awk -F, '{print $1}' *.csv"),
        ("awk", "awk -- '{print}' *.csv"),
        ("rg", "rg foo *.ts"),
        ("rg", "rg foo *"),
        ("rg", "rg -g *.ts foo"),
        ("rg", "rg '?-pre' x"),
        ("rg", "rg -- ?-pre x"),
        ("rg", "rg \"$x\" src"),
        ("rg", "rg $x src"),
        ("rg", "x=foo; rg $x src"),
        ("rg", "max=-1; x=foo; rg $x src"),
        ("fd", "fd -g *.ts"),
        ("fd", "fd *.ts src"),
    ] {
        assert!(!refused(program, text), "{text}");
    }
}
