use super::{git_grep_reads, prints_only};

#[test]
fn commands_that_only_print_are_taken() {
    for segment in [
        "echo '== rows'",
        "echo",
        "printf '%s\\n' a b",
        "printf '%-20s|%5.1f%%\\n' 3 2.5",
        "printf '%03d\\n' 7 -12",
        "printf '%s: %d\\n' rows 3 files 4",
        "printf '%*s\\n' 5 rows",
        "printf '%d%%: %s\\n' 40 done",
        "printf '== rows ==\\n'",
        "printf \"done\\n\"",
        "printf '\\033[32mok\\033[0m\\n'",
        "printf '\\e[1m%s\\n' ok",
        "cut -d'|' -f2 a.txt",
        "tr -d ' '",
        "nl -ba a.txt",
        "sort -t: -k2,2n a.txt",
        "sort",
        "uniq -c",
        "awk -F'|' 'NR>3{print $2}' a.txt",
        "awk '/a|b/ {n++} END {print n}' a.txt b.txt",
    ] {
        assert!(prints_only(segment), "{segment}");
    }
}

#[test]
fn forms_that_write_start_programs_or_set_variables_are_not_taken() {
    for segment in [
        "",
        "printf",
        "printf -v PATH ./bin",
        "printf '-v' PATH ./bin",
        "printf *",
        "printf %n PATH",
        "printf 'abc%5n' PATH",
        "printf '%ln' PATH",
        "printf '\\045n' PATH",
        "printf '\\x25n' PATH",
        "printf '\\033%n' PATH",
        "printf '%d' PATH=1",
        "printf '%d' 'a[$(./run)]'",
        "printf '%*s' PATH=1 x",
        "printf '%.*f' 2 PATH=1",
        "printf '%s: %d\\n' rows PATH=1",
        "printf '%s: %d\\n' rows 3 files PATH=1",
        "printf '%d%%%d' 4 PATH=1",
        "printf '%(%F)T' -1",
        "printf '%'",
        "sort -o pkg/a.py a.txt",
        "sort -uo pkg/a.py a.txt",
        "sort a.txt -opkg/a.py",
        "sort --output=pkg/a.py a.txt",
        "sort --out pkg/a.py a.txt",
        "sort --compress-program=./run a.txt",
        "sort -T pkg a.txt",
        "sort *",
        "uniq a.txt pkg/a.py",
        "uniq -c a.txt",
        "uniq ?c",
        "awk 'BEGIN{system(\"./run\")}'",
        "awk '{print > \"pkg/a.py\"}' a.txt",
        "awk '{print | \"sh\"}' a.txt",
        "awk 'BEGIN{while((getline l < \"b\")>0) print l}'",
        "awk -f run.awk a.txt",
        "awk -i inplace '{print}' a.txt",
        "awk ?f a.txt",
        "awk",
        "echo $HOME",
        "xargs cat",
        "tee pkg/a.py",
    ] {
        assert!(!prints_only(segment), "{segment}");
    }
}

#[test]
fn a_git_grep_that_only_prints_is_taken() {
    for segment in [
        "git grep -n 'def main'",
        "git grep -e '[A-Z]'",
        "git grep -nE '[a-z]+|x*' -- src",
        "git grep \"?x\"",
        "git grep --text x",
        "git grep x -- src/*.py",
        "git grep -c x HEAD -- a.py",
    ] {
        assert!(git_grep_reads(segment), "{segment}");
    }
}

#[test]
fn a_git_grep_that_may_start_a_program_is_not_taken() {
    for segment in [
        "git grep -O./run x",
        "git grep '-O./run' x",
        "git grep -nO x",
        "git grep --open-files-in-pager=./run x",
        "git grep --op x",
        "git grep --textconv x",
        "git grep --textc x",
        "git grep --tex x",
        "git grep --no-index x",
        "git grep --no-ind x",
        "git grep --untracked x",
        "git grep --unt x",
        "git grep --recurse-submodules x",
        "git grep --recurse-sub x",
        "git grep -f patterns.txt",
        "git grep --ext-grep x",
        "git grep x -- -O",
        "git grep ?O x",
        "git grep -* x",
        "git grep {-O,x} a",
        "git grep ''* x",
        "git grep $X x",
        "git grep \"$X\" x",
    ] {
        assert!(!git_grep_reads(segment), "{segment}");
    }
}
