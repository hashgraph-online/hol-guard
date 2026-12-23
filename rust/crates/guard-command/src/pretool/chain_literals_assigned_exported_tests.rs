use super::super::inline_one;
use super::command_unread;

/// The command with the kept value written at its use, when it can be.
fn read(command: &str) -> bool {
    inline_one(command).is_some()
}

#[test]
fn a_capitalised_name_is_kept_for_programs_that_only_read() {
    for command in [
        "RUN=$(gh run list); gh run view $RUN --log-failed | tail -40",
        "SHA=$(git rev-parse HEAD); gh run list --commit $SHA --limit 5",
        "J=$(gh api runs); gh api repos/example-org/app/actions/jobs/$J/logs | tail",
        "F=$(ls src); grep -c host $F",
        "N=$(wc -l < notes); echo \"$N lines\"; sed -n 1,5p notes",
        "N=$(wc -l < notes); if [ \"$N\" -gt 5 ]; then echo big; fi",
        "B=$(git branch --show-current); gh pr list --head $B --json number | jq length",
        "P=$(ls); for i in 1 2; do echo $P; done",
        "P=$(ls); ls | xargs grep -c host; echo $P",
        "P=$(ls); awk '{print $1}' notes; echo $P",
    ] {
        assert!(read(command), "{command}");
    }
}

#[test]
fn a_program_that_starts_another_keeps_the_name() {
    for later in [
        "npm test",
        "node build.js",
        "python3 -c 'print(1)'",
        "make",
        "sh run.sh",
        "./run.sh",
        "xargs npm test",
        "xargs -0 sh run.sh",
        "find . -exec sh run.sh {} +",
        "find . -execdir make ';'",
        "awk 'BEGIN{system(\"make\")}'",
        "awk '{print | \"sh\"}' notes",
        "awk -f run.awk notes",
        "rg --pre ./run.sh host",
        "sort --compress-program=./run.sh notes",
        "gh pr checkout 5",
        "gh pr merge 5",
        "gh run rerun 5",
        "gh run",
        "gh",
        "if true; then make; fi",
        "for i in 1 2; do make; done",
        "while ! make; do sleep 1; done",
        "A=1 make",
        "echo $(make)",
        "env make",
        "git fetch",
    ] {
        let kept = format!("P=$(ls); echo $P; {later}");
        assert!(!read(&kept), "{kept}");
        // A lowercase name reaches none of them.
        assert!(read("p=$(ls); echo $p"), "{later}");
    }
}

#[test]
fn a_name_a_program_reads_is_never_kept() {
    for name in [
        "PATH",
        "PAGER",
        "GH_HOST",
        "GH_REPO",
        "GIT_DIR",
        "BROWSER",
        "GREP_OPTIONS",
        "RIPGREP_CONFIG_PATH",
        "AWKPATH",
        "CURL_HOME",
        "HTTPS_PROXY",
        "LD_PRELOAD",
        "BASH_ENV",
        "API_TOKEN",
    ] {
        let command = format!("{name}=$(ls); gh run view 5; echo ${name}");
        assert!(!read(&command), "{command}");
    }
}

#[test]
fn find_is_read_by_what_it_does_with_the_names() {
    let unread = |text: &str| {
        let words: Vec<String> = text.split(' ').map(str::to_owned).collect();
        command_unread(&words)
    };
    assert!(unread("find . -name notes"));
    assert!(!unread("find . -name notes -exec make"));
    assert!(!unread("find . -okdir make"));
}
