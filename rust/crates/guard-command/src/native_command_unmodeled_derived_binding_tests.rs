//! A name assigned from an earlier literal (`id=${t%%:*}`, `b=${a}bar`,
//! `end=$((L+3))`) was left unbound, so a read that used it reviewed, and an
//! arithmetic or concatenated value blocked outright with no approval left to
//! give it. The value is computed from the literal alone, so the step is
//! judged on the operand the shell will pass.
use super::tests::{controls, decision, github};

#[test]
fn reads_of_a_value_derived_from_a_literal_allow() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "t=api:v2; id=${t%%:*}; echo \"$id\"",
        "t=api:v2; id=${t#*:}; echo \"$id\"",
        "f=README.md; d=${f%.md}; echo \"$d\"",
        "t=A; id=$t; echo \"$id\"",
        "a=foo; b=${a}bar; echo \"$b\"",
        "x=1; y=$((x+1)); echo \"$y\"",
        "L=5; sed -n \"${L},$((L+3))p\" README.md",
        "L=5; E=$((L*2+3)); sed -n \"${L},${E}p\" README.md",
        "f=README; g=${f}.md; wc -l \"$g\"",
    ] {
        assert_eq!(decision(&controls, command).0, "allow", "{command}");
    }
}

#[test]
fn a_derived_value_keeps_the_answer_of_what_it_names() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "d=.ssh; k=${d}/id_rsa; cat ~/$k",
        "f=id_rsa.md; k=${f%.md}; cat ~/.ssh/$k",
        "p=.e; q=${p}nv; cat \"$q\"",
        "L=5; sed -n \"${L},$((L+3))p\" .env",
        "f=README.md; g=${f%.md}; rm -rf \"$g\"",
        "x=1; y=$((x+1)); rm \"$y\"",
        "a=r; b=${a}m; $b -rf foo",
        "a=sh; b=${a}; echo hi | $b",
        "x=1; y=$((x+1)); echo \"$y\" > out.txt",
    ] {
        assert_ne!(decision(&controls, command).0, "allow", "{command}");
    }
}

#[test]
fn arithmetic_outside_the_read_forms_is_not_computed() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "x=5; y=$((x-9)); head -n $y README.md",
        "x=1; y=$((x/1)); echo \"$y\"",
        "x=010; y=$((x+1)); echo \"$y\"",
        "t=A; id=${t%%[a]*}; echo \"$id\"",
        "id=${HOME%%/*}; echo \"$id\"",
        "t=ab; echo \"$(t%a} ; rm -rf foo)\"",
        "t=ab; id=$(t%a} ; cat ~/.ssh/id_rsa); echo \"$id\"",
    ] {
        assert_ne!(decision(&controls, command).0, "allow", "{command}");
    }
}
