use super::{
    program_after_readers, readers_after_program, readers_text, runs_configured_ripgrep, Readers,
};

#[test]
fn readers_before_the_program_are_taken() {
    for projected in [
        "git diff --check && git diff && python3 -",
        "ls pkg; python3 -",
        "ls pkg\npython3 -",
        "git log --oneline -- pkg | head -20; python -",
        "rg -n 'def main' -g '*.py' && python3",
        "git status --short; cat pyproject.toml && python3 -I -",
        "git show HEAD:pkg/__init__.py | wc -l; pwd; python3 -",
        "git diff --name-only -z; python3 -",
        "git log --output-indicator-new=+ -1; python3 -",
        "grep -rz x pkg; python3 -",
        "git remote -v; python3 -",
        "git remote get-url origin && python3 -",
        "sed -n '400,470p' tests/a.py; python -",
        "git status --short; sed -n 1,20p a.py && python3 -",
    ] {
        assert!(program_after_readers(projected).is_some(), "{projected}");
    }
}

#[test]
fn anything_that_writes_starts_programs_or_follows_keeps_the_chain_bar() {
    for projected in [
        "python3 -",
        "python3 - && ls",
        "python3 -\nls",
        "ls; python3 - | tee out.txt",
        "ls | python3 -",
        "cd pkg && python3 -",
        "cd pkg; ls; python3 -",
        "sed -i s/a/b/ pkg/__init__.py; python3 -",
        "git checkout main && python3 -",
        "git -c core.pager=x log; python3 -",
        "git diff --output=pkg/x.py; python3 -",
        "git diff --ext-diff; python3 -",
        "git grep x; python3 -",
        "git remote update; python3 -",
        "git remote show origin; python3 -",
        "git -C .. remote -v; python3 -",
        "rg --pre ./run x; python3 -",
        "rg -z x; python3 -",
        "rg -nz x; python3 -",
        "rg --p'r'e=./run x; python3 -",
        "git diff --\"out\"put=pkg/x.py; python3 -",
        "git diff --out=pkg/x.py; python3 -",
        "git diff --ext; python3 -",
        "'git' diff --o'utput'=pkg/x.py; python3 -",
        "ls $HOME; python3 -",
        "ls \"$HOME\"; python3 -",
        "ls `pwd`; python3 -",
        "ls $(pwd); python3 -",
        "ls > pkg/x.py; python3 -",
        "ls || python3 -",
        "ls & python3 -",
        "PYTHONPATH=x ls; python3 -",
        "ls 'a; python3 -",
        "ls; python3 -c 'import os'",
        "ls; sh -",
        "{ ls; }; python3 -",
        "sed -i s/a/b/ pkg/x.py; python3 -",
        "sed -n '1p;w pkg/x.py' a.py; python3 -",
        "sed -n '1p\nw pkg/x.py' a.py; python3 -",
        "sed -n '1 e touch x' a.py; python3 -",
        "sed '1p' a.py; python3 -",
        "sed -n -f s.sed a.py; python3 -",
        "sed -E -n 1p a.py; python3 -",
        "sed -n '/\"x/p'\"\nw pkg/x.py\n# \"'\"' a.py; python3 -",
        "sed -n '/x\"/p'\"w pkg/x.py/y\"'\"'/p' a.py; python3 -",
    ] {
        assert_eq!(program_after_readers(projected), None, "{projected}");
    }
}

#[test]
fn readers_after_the_program_are_taken() {
    for projected in [
        "python3 -\nls",
        "python3 - && rg -n x README.md",
        "python3 - | head -20",
        "python3 -; echo done",
        "python3 -\nprintf 'x\\n'",
        "python3 - && wc -l pkg/a.py; cat pkg/b.py",
        "python3 -\nrg -n \"break_long|Wrapper\\(\" . --glob '!*.pyc'",
        "python3 -\ngrep -n \"a\\.b\" pkg/a.py",
    ] {
        assert!(readers_after_program(projected).is_some(), "{projected}");
    }
}

#[test]
fn a_tail_that_runs_git_writes_or_starts_programs_keeps_the_chain_bar() {
    for projected in [
        "python3 -",
        "python3 -\ngit status",
        "python3 - && git diff",
        "python3 - || ls",
        "python3 -\nls > x",
        "python3 -\nbash x.sh",
        "python3 -\nls $HOME",
        "python3 -\nrg --pre ./run x",
        "python3 -\nfd .",
        "python3 -\ncurl -s example.com",
        "python3 - & ls",
        "ls; python3 -; ls",
        "python3 -c 'import os'; ls",
        "sh -; ls",
        "python3 -\nrg \"x\\$HOME\" .",
        "python3 -\nrg \"x\\`pwd\\`\" .",
        "python3 -\nrg \"x\\\" > y \\\"\" .",
        "python3 -\nrg \"x\\\\\" .",
        "python3 -\nrg \"x\\\n\" .",
        "python3 -\nrg \"x\\",
    ] {
        assert_eq!(readers_after_program(projected), None, "{projected}");
    }
}

#[test]
fn the_readers_after_the_program_are_its_tail() {
    let projected = "python3 -\nls pkg";
    assert_eq!(readers_after_program(projected), Some("python3 -".len()));
    let Some(Readers::Tail(tail)) = readers_text(projected) else {
        panic!("a tail");
    };
    assert_eq!(tail, "\nls pkg");
    assert!(Readers::Tail(tail).spelled_in("python3 - <<'PY'\nprint(1)\nPY\nls pkg"));
    assert!(!Readers::Tail(tail).spelled_in("python3 - <<'PY'\nprint(1)\nPY\nls pkg2"));
}

#[test]
fn the_program_starts_after_the_last_separator() {
    let projected = "ls pkg; python3 -";
    assert_eq!(program_after_readers(projected), Some("ls pkg;".len()));
}

#[test]
fn ripgrep_that_reads_its_configuration_file_is_seen() {
    for lead in [
        "ls; rg -n x pkg | head;",
        "git diff && 'rg' x;",
        "rg x -- --no-config;",
        "rg -e --no-config x;",
        "rg -g --no-config x;",
    ] {
        assert!(runs_configured_ripgrep(lead), "{lead}");
    }
    for lead in ["rg --no-config -n x;", "git diff && ls pkg;"] {
        assert!(!runs_configured_ripgrep(lead), "{lead}");
    }
}

#[test]
fn a_pytest_run_may_lead_the_program_but_never_follow_it() {
    for projected in [
        "pytest -q tests/test_a.py && python3 -",
        "pytest -q tests && python3",
        "pytest -q -x && python -",
        "python -m pytest -q tests/test_a.py && python -",
        "python3.12 -m pytest -q; git diff --stat; python3 -",
        "pytest -q | tail -5; python3 -",
    ] {
        assert!(program_after_readers(projected).is_some(), "{projected}");
    }
    for projected in [
        "python3 -\npytest -q tests/test_a.py",
        "python3 - && python -m pytest -q",
        "PYTHONPATH=x pytest -q && python3 -",
        "pytest -q | python3 -",
        "pytest -q || python3 -",
        "py.test -q && python3 -",
        "python -X dev -m pytest -q && python3 -",
        "node -m pytest && python3 -",
        "pythonx -m pytest && python3 -",
        "pytest $ARGS && python3 -",
    ] {
        assert_eq!(program_after_readers(projected), None, "{projected}");
        assert_eq!(readers_after_program(projected), None, "{projected}");
    }
}
