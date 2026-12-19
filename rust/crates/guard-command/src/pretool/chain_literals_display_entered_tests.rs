use super::super::super::substitution_spans;
use super::{entry_end, judged};

fn judged_text(command: &str) -> String {
    let (spans, masked) = substitution_spans(command).unwrap();
    let masked: Vec<char> = masked.chars().collect();
    judged(&masked, spans.last().unwrap(), super::super::DISPLAY_VALUE)
}

fn enters(command: &str) -> bool {
    entry_end(&command.chars().collect::<Vec<char>>()) > 0
}

#[test]
fn the_command_is_judged_behind_the_opening_cd() {
    for (command, expected) in [
        ("cd src && echo \"$(ls)\"", "cd src && ls"),
        ("cd src && pwd && echo \"$(ls)\"", "cd src && ls"),
        ("cd \"a b\" && echo \"$(ls)\"", "cd \"a b\" && ls"),
        ("cd ~/site && echo \"$(ls)\"", "cd ~/site && ls"),
        ("echo \"$(ls)\"", "ls"),
    ] {
        assert_eq!(judged_text(command), expected, "{command}");
    }
}

#[test]
fn a_step_that_runs_after_a_failed_cd_is_judged_for_both_directories() {
    for command in [
        "cd src; echo \"$(ls)\"",
        "cd src\necho \"$(ls)\"",
        "cd src && pwd; echo \"$(ls)\"",
        "cd src && pwd || echo \"$(ls)\"",
        "cd src && pwd\necho \"$(ls)\"",
    ] {
        assert_eq!(judged_text(command), "cd src; ls", "{command}");
    }
}

#[test]
fn only_a_literal_directory_every_later_step_runs_in_is_read() {
    for command in [
        "cd && ls",
        "cd - && ls",
        "cd +1 && ls",
        "cd ~build && ls",
        "cd a~b && ls",
        "cd \"~/a\" && ls",
        "cd $d && ls",
        "cd \"$(git rev-parse --show-toplevel)\" && ls",
        "cd a* && ls",
        "cd a\\ b && ls",
        "cd a b && ls",
        "cd -- a && ls",
        "cd a | ls",
        "cd a || ls",
        "cd a & ls",
        "cd a && sleep 1 & ls",
        "cd a && make &> log; ls",
        "cd a > log && ls",
        "cd a;; ls",
        "cdx a && ls",
        "pwd && cd a && ls",
        "(cd a && ls)",
    ] {
        assert!(!enters(command), "{command}");
    }
    assert!(enters("cd a && make 2>&1 && ls"));
}

#[test]
fn an_ampersand_inside_a_plain_quoted_word_is_text() {
    for command in [
        "cd src && echo \"lines & files: $(wc -l < one.ts)\"",
        "cd src && echo 'a & b' && ls",
        "cd src && gh api \"repos/example-org/site/pulls?state=open&per_page=5\"",
        "cd src && echo \"${name} & $(ls)\"",
        "cd src && echo a\\\\ && make 2>&1",
    ] {
        assert!(enters(command), "{command}");
    }
    for command in [
        "cd src && echo \"a\" & echo \"b\"",
        "cd src && echo 'a' & ls",
        "cd src && echo \\\" & echo \\\"",
        "cd src && echo \\' & echo \\'",
        "cd src && ls # it's\nmake & echo 'b'",
        "cd src && cat <<E\nit's\nE\nmake & echo 'b'",
        "cd src && echo $'it\\'s' & echo 'b'",
        "cd src && echo \"$(echo '\"')\" & echo \"b\"",
        "cd src && echo \"$(make & ls)\"",
        "cd src && echo \"${a:-'}\" & echo \"'\"",
        "cd src && echo \"a & b",
        // An escaped first character leaves a lone `&` behind it.
        "cd src && sleep 1 \\>& echo b",
        "cd src && sleep 1 \\>&1",
        "cd src && sleep 1 \\&& echo b",
        "cd src && sleep 1 \\\\\\&& echo b",
    ] {
        assert!(!enters(command), "{command}");
    }
}
