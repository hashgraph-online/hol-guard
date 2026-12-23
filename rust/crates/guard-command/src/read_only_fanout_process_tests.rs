use super::{keeps_ids, lists_ids, prints_one_number, xargs_ps, PROCESS_ID};

fn words(text: &str) -> Vec<&str> {
    text.split(' ').collect()
}

fn owned(text: &str) -> Vec<String> {
    words(text).into_iter().map(str::to_owned).collect()
}

#[test]
fn only_a_lookup_that_prints_ids_counts() {
    for command in [
        "pgrep node",
        "pgrep -f build",
        "pgrep -nf build",
        "pgrep -P 4120",
        "pgrep -P4120,4121 node",
        "pgrep -d, node",
        "pgrep -d , -f node",
    ] {
        assert!(lists_ids(&words(command)), "{command}");
    }
    for command in [
        "pgrep -l node",
        "pgrep -fl node",
        "pgrep -a node",
        "pgrep -d x node",
        "pgrep -P node",
        "pgrep node -l",
        "pgrep -F server.pid",
        "pkill node",
        "cat server.pid",
        "lsof -ti",
    ] {
        assert!(!lists_ids(&words(command)), "{command}");
    }
}

#[test]
fn only_a_filter_that_keeps_whole_ids_counts() {
    for command in [
        "head -1",
        "head -n 3",
        "tail -n1",
        "sort -n",
        "paste -sd, -",
        "paste -s -d, -",
        "paste -s -d , -",
        "tr \\n ,",
    ] {
        assert!(keeps_ids(&words(command)), "{command}");
    }
    for command in [
        "head -1 names.txt",
        "head -c 3",
        "sort -o out.txt",
        "paste -sd, names.txt",
        "paste -sdx -",
        "tr 0-9 a-j",
        "sed s/1/-e/",
        "xargs echo",
    ] {
        assert!(!keeps_ids(&words(command)), "{command}");
    }
}

#[test]
fn xargs_places_the_ids_after_the_process_option() {
    for (arguments, expected) in [
        ("ps -o pid,etime -p", "-o pid,etime -p ID"),
        ("-n1 ps -fp", "-fp ID"),
        ("-r -n 1 ps -p", "-p ID"),
        ("-I{} ps -p {} -o command=", "-p ID -o command="),
        ("-I {} ps -o etime= -p {}", "-o etime= -p ID"),
    ] {
        assert_eq!(
            xargs_ps(&owned(arguments)),
            Some(owned(&expected.replace("ID", PROCESS_ID))),
            "{arguments}"
        );
    }
    for arguments in [
        "ps",
        "ps -o",
        "ps -p 12",
        "kill",
        "kill -9",
        "-I{} ps -o {}",
        "-I{} ps -p {} -o {}",
        "-I{} ps -p x{}",
        "-I{} -n1 ps -p {}",
        "-I p ps -p p",
        "-a ids.txt ps -p",
        "sh -c ps",
        "/tmp/ps -p",
    ] {
        assert_eq!(xargs_ps(&owned(arguments)), None, "{arguments}");
    }
}

/// A joined option is split after its two ASCII characters, never inside a
/// wider character: `ps €` is refused, not a panic.
#[test]
fn a_joined_option_splits_only_after_the_flag() {
    assert!(prints_one_number(&words("-oppid= -p42")));
    for arguments in ["€", "-€", "-o€ -p 42", "-p", "-o", "ab"] {
        assert!(!prints_one_number(&words(arguments)), "{arguments}");
    }
}
