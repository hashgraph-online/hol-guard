use super::{python_beside_readers, runs_configured_ripgrep, Readers};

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
        "git grep -n 'def main' | head; python3 -",
        "git grep -e '[A-Z]'; python3 -",
        "echo '== rows'; python3 -",
        "awk -F'|' 'NR>3{print $2}' README.md | tail -5\npython3 -",
        "ls pkg | sort | uniq -c; python3 -",
        "cut -d: -f1 a.txt && python3 -",
    ] {
        assert!(python_beside_readers(projected), "{projected}");
    }
}

#[test]
fn anything_that_writes_starts_programs_or_follows_keeps_the_chain_bar() {
    for projected in [
        "python3 -",
        "ls; python3 - | tee out.txt",
        "ls | python3 -",
        "cd pkg && python3 -",
        "cd pkg; ls; python3 -",
        "sed -i s/a/b/ pkg/__init__.py; python3 -",
        "git checkout main && python3 -",
        "git -c core.pager=x log; python3 -",
        "git diff --output=pkg/x.py; python3 -",
        "git diff --ext-diff; python3 -",
        "git grep -O./run x; python3 -",
        "git grep -nO x; python3 -",
        "git grep --open-files-in-pager=./run x; python3 -",
        "git grep --open x; python3 -",
        "git grep ?O x; python3 -",
        "git grep --textconv x; python3 -",
        "printf %n PATH; python3 -",
        "printf -v PATH ./bin; python3 -",
        "python3 -; printf -v PATH ./bin",
        "ls; python3 -; printf %n PATH; git status",
        "git grep --no-index x; python3 -",
        "git grep --recurse-submodules x; python3 -",
        "ls | sort -o pkg/x.py; python3 -",
        "awk '{print > \"pkg/x.py\"}' a.txt; python3 -",
        "ls | tee pkg/x.py; python3 -",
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
        assert!(!python_beside_readers(projected), "{projected}");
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
        "python3 -\npython -m pytest -q tests/test_a.py",
        "python3 - && python3 -m unittest -q",
        "python3 -\npython tests/test_a.py",
        "python3 -\npytest -q && echo ok",
        "python3 -\npython3.12 -m pytest",
        "python3 -\ngit status --short",
        "python3 - && git diff -- pkg/a.py",
        "python3 -\ngit diff --stat && git log --oneline -3 | head -3",
        "python3 -\npython -m pytest -q; git show --stat HEAD",
        "python3 -\ngit status --short # what changed",
        "python3 -\nrg -n 'issue #12' pkg/a.py",
        "python3 -\ngit show HEAD#'x'",
        "test -f pkg/a.py && python3 -",
        "[ -d pkg ] && python3 -",
        "python3 -\ntest -s out.txt",
        "PYTHONPATH=src python3 -\ngit diff --check",
        "ls pkg && PYTHONPATH=. python -O -",
        "ls; python3 -; ls",
        "echo a\npython3 -\npytest -q",
    ] {
        assert!(python_beside_readers(projected), "{projected}");
    }
}

#[test]
fn a_tail_that_runs_git_writes_or_starts_programs_keeps_the_chain_bar() {
    for projected in [
        "python3 -",
        "python3 -\ngit add -A",
        "python3 -\ngit commit -qam x",
        "python3 -\ngit checkout -- pkg/a.py",
        "python3 -\ngit reset --hard",
        "python3 -\ngit config core.pager ./run",
        "python3 -\ngit -c core.pager=./run log",
        "python3 -\ngit -C .. status",
        "python3 -\ngit diff --ext-diff",
        "python3 -\ngit diff --output=pkg/a.py",
        "python3 -\ngit diff --out=pkg/a.py",
        "python3 -\ngit diff > pkg/a.py",
        // A quote in a comment opens nothing: the next line is its own command.
        "python3 -\ngit diff # '\ngit add -A\n# '",
        "python3 -\nls # \"\nrm -rf pkg\n# \"",
        "python3 -\nls;# don't\ngit add -A # '",
        "GIT_EXTERNAL_DIFF=./run python3 -\ngit diff",
        "python3 -\nGIT_EXTERNAL_DIFF=./run git diff",
        "python3 - || ls",
        "python3 -\nls > x",
        "python3 -\nbash x.sh",
        "python3 -\npython -m pip install x",
        "python3 -\npython -m http.server",
        "python3 -\npython -c 'print(1)'",
        "python3 -\npython -",
        "python3 -\npython -S tests/test_a.py",
        "python3 -\npython run.sh",
        "python3 -\npython3x -m pytest",
        "python3 -\nls $HOME",
        "python3 -\nrg --pre ./run x",
        "python3 -\nfd .",
        "python3 -\ncurl -s example.com",
        "python3 - & ls",
        "ls; python3 -; ls > x",
        "ls > x; python3 -; ls",
        "ls; python3 -; git add -A",
        "ls; python3 -; rm -rf pkg",
        "git add -A; python3 -; ls",
        "ls; python3 -; ls; python3 -",
        "ls | python3 -; ls",
        "python3 -c 'import os'; ls",
        "sh -; ls",
        "python3 -\nrg \"x\\$HOME\" .",
        "python3 -\nrg \"x\\`pwd\\`\" .",
        "python3 -\nrg \"x\\\" > y \\\"\" .",
        "python3 -\nrg \"x\\\\\" .",
        "python3 -\nrg \"x\\\n\" .",
        "python3 -\nrg \"x\\",
    ] {
        assert!(!python_beside_readers(projected), "{projected}");
    }
}

#[test]
fn the_readers_after_the_program_are_its_tail() {
    let projected = "python3 -\nls pkg";
    let tail = Readers::of(projected).expect("a tail");
    assert!(tail.spelled_in("python3 - <<'PY'\nprint(1)\nPY\nls pkg"));
    assert!(!tail.spelled_in("python3 - <<'PY'\nprint(1)\nPY\nls pkg2"));
}

/// Readers piped from the program on the heredoc's own first line run after
/// it just as readers after the body do; a redirect, another command after
/// the body or readers in front of the heredoc keep the chain bar.
#[test]
fn readers_on_the_heredoc_line_are_its_tail() {
    let projected = "python3 | grep -v DeprecationWarning";
    let tail = Readers::of(projected).expect("a tail");
    for command in [
        "python3 <<'EOF' | grep -v DeprecationWarning\nprint(1)\nEOF",
        "python3 <<'EOF' 2>&1 | grep -v DeprecationWarning\nprint(1)\nEOF\n",
        "python3 <<-'EOF' | grep -v DeprecationWarning\n\tprint(1)\n\tEOF\n",
    ] {
        assert!(tail.spelled_in(command), "{command:?}");
    }
    for command in [
        "python3 <<'EOF' | grep -v DeprecationWarning > out.txt\nprint(1)\nEOF",
        "python3 | grep -v DeprecationWarning <<'EOF'\nprint(1)\nEOF",
        "python3 <<'EOF' | grep -v DeprecationWarning\nprint(1)\nEOF\nrm -rf pkg",
    ] {
        assert!(!tail.spelled_in(command), "{command:?}");
    }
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
