use super::with_alarms_as_timeouts;
use crate::native_command_controls::unmodeled::expansion_tests::decision_at;
use crate::native_command_controls::unmodeled::tests::{controls, github};

const REMOTE: &str =
    "perl -e 'alarm 60; exec @ARGV' ssh web-1 'bash -s' <<'EOF'\nset -e\ncd /srv/app\nuptime\nEOF\n";

fn decide(controls: &super::CompiledNativeCommandControls, command: &str) -> String {
    let kept = tempfile::tempdir().unwrap();
    let root = crate::runtime_read_paths::canonicalize_text(kept.path()).unwrap();
    decision_at(controls, &root, &root, command, &[]).0
}

#[test]
fn a_remote_script_under_the_time_limit_is_reviewed() {
    let on = controls(github("enabled", None), false);
    assert_eq!(decide(&on, REMOTE), "review");
    for more in ["rm -rf ~\n", "hol-guard uninstall\n"] {
        assert_eq!(decide(&on, &format!("{REMOTE}{more}")), "block", "{more}");
    }
    let other = REMOTE.replace("@ARGV'", "@ARGV; unlink q(x)'");
    assert_eq!(decide(&on, &other), "block");
}

#[test]
fn a_turned_off_tool_or_a_managed_policy_keeps_the_block() {
    let off = controls(github("disabled", None), false);
    assert_eq!(decide(&off, REMOTE), "block");
    let mut managed = controls(github("enabled", None), false);
    managed.binding.managed_revision = 1;
    assert_eq!(decide(&managed, REMOTE), "block");
    let locked = controls(github("enabled", None), true);
    assert_eq!(decide(&locked, REMOTE), "block");
}

#[test]
fn the_idiom_reads_as_a_time_limit() {
    for (text, read) in [
        (
            "perl -e 'alarm 60; exec @ARGV' ssh web-1 uptime",
            "timeout 60 ssh web-1 uptime",
        ),
        (
            "cd app && CI=1 /usr/bin/perl -e 'alarm(5);exec @ARGV;' -- bash run.sh | tail -3",
            "cd app && CI=1 timeout 5 bash run.sh | tail -3",
        ),
        (
            "for h in a b; do perl -e \"alarm 9; exec @ARGV\" ssh $h date; done",
            "for h in a b; do timeout 9 ssh $h date; done",
        ),
        (
            "x=$(perl -e 'alarm 9; exec @ARGV' ls); perl -e 'alarm 8; exec @ARGV' ls",
            "x=$(timeout 9 ls); timeout 8 ls",
        ),
        (
            "perl -e 'alarm 9; exec @ARGV' cat <<'E'\nperl -e 'alarm 9; exec @ARGV' ls\nE",
            "timeout 9 cat <<'E'\nperl -e 'alarm 9; exec @ARGV' ls\nE",
        ),
        // Words inside one argument change nothing in this shell.
        (
            "perl -e 'alarm 9; exec @ARGV' ssh web-1 'source env; echo $PERL_VERSION'",
            "timeout 9 ssh web-1 'source env; echo $PERL_VERSION'",
        ),
        (
            "echo \u{a0}x; perl -e 'alarm (9); exec @ARGV' ls",
            "echo \u{a0}x; timeout 9 ls",
        ),
        // What another program is handed sets nothing here.
        (
            "set -e; export GH_TOKEN=x; echo declare -n; printf '%s' -v \"$x\"; command -v ls; perl -e 'alarm 9; exec @ARGV' ssh web-1 'echo ${PERL5OPT:-none}; export PATH=/x'",
            "set -e; export GH_TOKEN=x; echo declare -n; printf '%s' -v \"$x\"; command -v ls; timeout 9 ssh web-1 'echo ${PERL5OPT:-none}; export PATH=/x'",
        ),
        (
            "for h in a b; do\n  if perl -e 'alarm 9; exec @ARGV' ls \"$h\"; then echo ok; fi\ndone",
            "for h in a b; do\n  if timeout 9 ls \"$h\"; then echo ok; fi\ndone",
        ),
        // Nothing joins the lines of a body whose delimiter is quoted.
        (
            "perl -e 'alarm 9; exec @ARGV' ssh web-1 'bash -s' <<'E'\nls \\\n-l\nE\n",
            "timeout 9 ssh web-1 'bash -s' <<'E'\nls \\\n-l\nE\n",
        ),
        (
            "export A=\"$B\"; read -r x < f; perl -e 'alarm 9; exec @ARGV' ls \"$x\"",
            "export A=\"$B\"; read -r x < f; timeout 9 ls \"$x\"",
        ),
        // The body runs on the other machine, whatever it redefines there.
        (
            "perl -e 'alarm 9; exec @ARGV' ssh web-1 'bash -s' <<'E' | tail -1\n. ./it's\nE\nperl -e 'alarm 8; exec @ARGV' ls",
            "timeout 9 ssh web-1 'bash -s' <<'E' | tail -1\n. ./it's\nE\ntimeout 8 ls",
        ),
    ] {
        assert_eq!(
            with_alarms_as_timeouts(text).as_deref(),
            Some(read),
            "{text}"
        );
    }
}

#[test]
fn anything_looser_is_not_read_as_one() {
    for text in [
        // Another program, or more than one.
        "perl -e 'alarm 60; exec @ARGV; unlink glob q(*)' ls",
        "perl -e 'alarm 60; system @ARGV' ls",
        "perl -e 'exec @ARGV' ls",
        "perl -Mx -e 'alarm 60; exec @ARGV' ls",
        "perl -e 'alarm 60; exec @ARGV' -e 'unlink 1' ls",
        "perl -e 'alarm 60; exec @ARGV' -Mx ls",
        "perl -e 'alarm 60; exec @ARGV'x ls",
        "./perl -e 'alarm 60; exec @ARGV' ls",
        "perl -e 'alarm 60; exec @ARGV' ~/bin/check",
        "cat <<E \\\n; perl() { ./x; }\nE\nperl -e 'alarm 5; exec @ARGV' ls",
        // No timer, or another one than it seems.
        "perl -e 'alarm60; exec @ARGV' ls",
        "perl -e 'alarm (60; exec @ARGV' ls",
        "perl -e 'alarm 60); exec @ARGV' ls",
        "perl -e 'alarm 010; exec @ARGV' ls",
        // One argument with a space reaches a shell.
        "perl -e 'alarm 60; exec @ARGV' 'ls; rm -rf x'",
        "perl -e 'alarm 60; exec @ARGV' \"$RUN\"",
        "perl -e 'alarm 60; exec @ARGV' ls$X",
        // The quotes pair up another way, so the shell runs what they held.
        "echo 'perl -e 'alarm 5; exec @ARGV' ls'",
        "echo \"perl -e 'alarm 5; exec @ARGV' ls\"",
        "echo perl -e 'alarm 5; exec @ARGV' ls",
        "# it's\nperl -e 'alarm 5; exec @ARGV' ls",
        "cat <<'E' 'x\nE\ny'; perl -e 'alarm 5; exec @ARGV' ls",
        "cat <<'E'\nx\nperl -e 'alarm 5; exec @ARGV' ls",
        // `perl` means, or first loads, something else.
        "perl() { ./x; }; perl -e 'alarm 5; exec @ARGV' ls",
        "perl -e 'alarm 5; exec @ARGV' ssh h <<'E'\nls\nE\nalias perl=./x",
        "perl\t() { ./x; }; perl -e 'alarm 5; exec @ARGV' ls",
        "function perl { ./x; }; perl -e 'alarm 5; exec @ARGV' ls",
        "'alias' perl=./x; perl -e 'alarm 5; exec @ARGV' ls",
        "ha\\sh -p ./x perl; perl -e 'alarm 5; exec @ARGV' ls",
        "X=hash; $X -p ./x perl; perl -e 'alarm 5; exec @ARGV' ls",
        "\u{a0}perl -e 'alarm 5; exec @ARGV' ls",
        "alias perl=./x; perl -e 'alarm 5; exec @ARGV' ls",
        "hash -p ./x perl; perl -e 'alarm 5; exec @ARGV' ls",
        ". ./x; perl -e 'alarm 5; exec @ARGV' ls",
        "PERL5OPT=-Mx perl -e 'alarm 5; exec @ARGV' ls",
        "export PERL5LIB=x; perl -e 'alarm 5; exec @ARGV' ls",
        "trap 'perl() { ls; }' DEBUG\nperl -e 'alarm 5; exec @ARGV' ls",
        "name=PERL5OPT\nexport \"$name=-Mx\"\nperl -e 'alarm 5; exec @ARGV' ls",
        "declare -n p=PATH; p=./bin:$PATH; perl -e 'alarm 5; exec @ARGV' ls",
        "typeset -gn p=PATH; p=./bin; perl -e 'alarm 5; exec @ARGV' ls",
        "n=PERL5OPT; printf -v \"$n\" x; perl -e 'alarm 5; exec @ARGV' ls",
        "set -a; : \"${PERL5OPT:=-Mx}\"; perl -e 'alarm 5; exec @ARGV' ls",
        "cat <<E\nx\\\nE\nperl -e 'alarm 5; exec @ARGV' ls\nE\n",
        "o=-vPATH; printf \"$o\" ./bin; perl -e 'alarm 5; exec @ARGV' ls",
        "o=-v; printf $o PATH ./bin; perl -e 'alarm 5; exec @ARGV' ls",
        "o='-p PATH'; wait -n $o; perl -e 'alarm 5; exec @ARGV' ls",
        "set -a; n=PERL5OPT; : \"${!n:=-Mx}\"; perl -e 'alarm 5; exec @ARGV' ls",
        "printf '1234%n' PATH; perl -e 'alarm 5; exec @ARGV' ls",
        "printf -- 'x%-3ln' PATH; perl -e 'alarm 5; exec @ARGV' ls",
        "f=%n; printf \"x$f\" PATH; perl -e 'alarm 5; exec @ARGV' ls",
        "printf x* PATH; perl -e 'alarm 5; exec @ARGV' ls",
        "printf {x%n,PATH}; perl -e 'alarm 5; exec @ARGV' ls",
        "read {PATH,x} < f; perl -e 'alarm 5; exec @ARGV' ls",
        "export PA{TH=./bin,X}; perl -e 'alarm 5; exec @ARGV' ls",
        "e{xport,} PATH=./bin; perl -e 'alarm 5; exec @ARGV' ls",
        "{ export PATH=./bin; }; perl -e 'alarm 5; exec @ARGV' ls",
        "ls {PATH}>x; perl -e 'alarm 5; exec @ARGV' ls",
        "time -p export PATH=./bin; perl -e 'alarm 5; exec @ARGV' ls",
        "read < x PATH; perl -e 'alarm 5; exec @ARGV' ls",
        "n=PATH; read <x \"$n\"; perl -e 'alarm 5; exec @ARGV' ls",
        "o=-n; declare $o p=PATH; p=./bin; perl -e 'alarm 5; exec @ARGV' ls",
        "e=export; $e PATH=./bin; perl -e 'alarm 5; exec @ARGV' ls",
        "n=PATH; mapfile -t \"$n\" < x; perl -e 'alarm 5; exec @ARGV' ls",
        "n=PATH; getopts a \"$n\"; perl -e 'alarm 5; exec @ARGV' ls",
        "n=PATH; unset \"$n\"; perl -e 'alarm 5; exec @ARGV' ls",
        ">x export PATH=./bin; perl -e 'alarm 5; exec @ARGV' ls",
        "export>x PATH=./bin; perl -e 'alarm 5; exec @ARGV' ls",
        "for PATH in ./bin; do perl -e 'alarm 5; exec @ARGV' ls; done",
        "if ls; then PATH=./bin; fi; perl -e 'alarm 5; exec @ARGV' ls",
        "command export PATH=./bin; perl -e 'alarm 5; exec @ARGV' ls",
        "export PATH=./bin:$PATH; perl -e 'alarm 5; exec @ARGV' ls",
        "export \"PATH\"=./bin; perl -e 'alarm 5; exec @ARGV' ls",
        "PATH+=:./bin; perl -e 'alarm 5; exec @ARGV' ls",
        "read PATH < x; perl -e 'alarm 5; exec @ARGV' ls",
        "LD_PRELOAD=./x perl -e 'alarm 5; exec @ARGV' ls",
    ] {
        assert_eq!(with_alarms_as_timeouts(text), None, "{text}");
    }
}
