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
fn a_kept_commit_may_reach_a_git_read_that_starts_the_repositorys_programs() {
    for lookup in [
        "git merge-base HEAD main",
        "git rev-parse HEAD~1",
        "git rev-parse 'HEAD^{commit}'",
        "git rev-parse --short main",
    ] {
        for later in [
            "git diff $B",
            "git diff $B..HEAD --stat",
            "git diff $B HEAD -- src | head",
            "git status --short; git show $B",
            "echo $(git diff --stat HEAD); git show $B",
        ] {
            assert!(read(&format!("B=$({lookup}); {later}")), "{later}");
        }
        for later in ["git commit -m x; git show $B", "npm test; git diff $B"] {
            assert!(!read(&format!("B=$({lookup}); {later}")), "{later}");
        }
    }
    // Any other value could name a program one of those hooks starts.
    for kept in [
        "ls",
        "cat notes",
        "git config user.name",
        "git log -3 --format=%h",
        // Printed back as typed when no ref has the name.
        "git rev-parse sh",
        "git rev-parse 'tools/run^{commit}'",
    ] {
        assert!(!read(&format!("B=$({kept}); git diff $B")), "{kept}");
    }
}

#[test]
fn a_braced_kept_commit_names_a_file_of_that_commit() {
    for name in ["b", "BASE"] {
        let kept = format!("{name}=$(git rev-parse HEAD); git show");
        assert!(read(&format!("{kept} ${{{name}}}:docs/a.md | head -5")));
        assert!(read(&format!("{kept} \"${{{name}}}:docs/a.md\"")));
        // zsh reads the text after an unbraced name as a modifier.
        assert!(!read(&format!("{kept} ${name}:docs/a.md")));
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
        "awk -E run.awk notes",
        "awk -i run.awk '1' notes",
        "awk '@load \"run\"; 1' notes",
        "awk \"$q\" notes",
        "sed e notes",
        "sed '1e make' notes",
        "sed 's/a/make/e' notes",
        "sed 's/a/b/;1e make' notes",
        "sed -n 1p notes -f run.sed",
        "sed -f run.sed notes",
        "sed \"$q\" notes",
        "jq -n env",
        "jq -n \"$(printf env)\"",
        "jq -n \"$q\"",
        "jq . notes.json -f read.jq",
        "jq --arg q 1 env notes.json",
        "jq 'import \"run\" as r; 1' notes.json",
        "jq '$ENV.P' notes.json",
        "jq -f read.jq notes.json",
        "jq -rf read.jq notes.json",
        "jq '.a | env.P' notes.json",
        "gh pr view 5 --web",
        "gh pr view 5 -w",
        "gh pr view 5 -cw",
        "ls | xargs -n 1 make",
        "ls | xargs -dn make cat",
        "cat notes | xargs jq -nr",
        "cat notes | xargs rg host",
        "cat notes | xargs sort",
        "cat notes | xargs -I X awk X src/one.ts",
        "xargs -- -n 1 cat",
        "xargs -a cat sh run.sh",
        "xargs --arg-file cat sh run.sh",
        "xargs --max-lines sh cat",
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
        let followed = format!("p=$(ls); echo $p; {later}");
        assert!(read(&followed), "{followed}");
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
        "HOSTALIASES",
        "LOCALDOMAIN",
        "RES_OPTIONS",
        "RESOLV_HOST_CONF",
        "GLIBC_TUNABLES",
        "KRB5CCNAME",
        "KRB5_KTNAME",
        "NETRC",
        "IPFS_GATEWAY",
        "NTLMUSER",
        "LDAPCONF",
        "LDAPURI",
        "NIS_GROUP",
        "DBUS_SESSION_BUS_ADDRESS",
        "CODESPACES",
        "GLAMOUR_STYLE",
        "DEBUG",
        "TZ",
        "ZONEINFO",
        "ICU_DATA",
        "LANGUAGE",
        "TEXTDOMAIN",
        "GMON_OUT_PREFIX",
        "MEMUSAGE_OUTPUT",
        "LSOFDEVCACHE",
        "STTY",
        "FCEDIT",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "FAKECHROOT_BASE",
        "APPLE_FRAMEWORKS_ROOT",
        "CFNETWORK_DIAGNOSTICS",
        "NSS_SDB_USE_CACHE",
        "P11_KIT_STRICT",
    ] {
        let command = format!("{name}=$(ls); gh run view 5; echo ${name}");
        assert!(!read(&command), "{command}");
        let unused = format!("{name}=$(ls); curl -s https://example.com/x");
        assert!(!read(&unused), "{unused}");
    }
}

/// A name that only holds one of those short names stays an ordinary one.
#[test]
fn a_name_that_only_holds_a_steering_name_is_kept() {
    for name in ["BUILD_DEBUG_ID", "SRC_LANGUAGES", "DISPLAYED", "DOMAIN"] {
        let command = format!("{name}=$(ls); echo ${name}");
        assert!(read(&command), "{command}");
    }
}

#[test]
fn option_values_are_not_taken_for_the_program() {
    for later in [
        "find src -name '*.ts' -print0 | xargs -0 -n 1 cat",
        "ls | xargs -P 2 -L 1 basename",
        "ls | xargs -n1 wc -l",
        "gh run list -w ci.yml",
        "jq -r '.items | length' notes.json",
        "sed -n 1,5p notes",
        "sed 's/a/b/' notes",
        "sed -n '/one/,/two/p' notes",
        "awk -F '|' '{print $2}' notes",
        "awk -F: -v n=\"$P\" 'NR==n' notes",
        "awk 'BEGIN{print 5-1}'",
        "jq -r .name \"$P\"",
        "jq '.environment' notes.json",
        "jq '.env' notes.json",
        "jq length environment.json",
    ] {
        let kept = format!("P=$(ls); echo $P; {later}");
        assert!(read(&kept), "{kept}");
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
