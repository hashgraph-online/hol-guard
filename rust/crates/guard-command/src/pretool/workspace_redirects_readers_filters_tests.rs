use super::prints_only;

#[test]
fn commands_that_only_print_are_taken() {
    for segment in [
        "echo '== rows'",
        "echo",
        "printf '%s\\n' a b",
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
