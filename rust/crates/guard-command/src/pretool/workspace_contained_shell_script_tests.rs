//! What an outside shell script may hold and still be granted: patterns that
//! may reach a credential file and git commands that discard work.

use super::Scratch;

#[test]
fn a_shell_script_whose_pattern_may_reach_a_credential_file_is_not_granted() {
    let scratch = Scratch::new();
    scratch.write("workspace/brand-github-token.txt", "x\n");
    scratch.write("workspace/notes/plan.md", "x\n");
    for (name, body, granted) in [
        (
            "notes.sh",
            "#!/bin/sh\nif [ -d notes ]; then ls notes/*.md; fi\n",
            true,
        ),
        ("find.sh", "#!/bin/sh\nfind . -name '*.md'\n", true),
        ("glob.sh", "#!/bin/sh\ncat brand-github-to?en.txt\n", false),
        ("star.sh", "#!/bin/sh\ncat *.txt\n", false),
        (
            "brace.sh",
            "#!/bin/sh\ncat brand-github-{token,x}.txt\n",
            false,
        ),
    ] {
        let script = scratch.write(&format!("scratch/{name}"), body);
        let grant = scratch.grant(&format!("bash {}", script.display()));
        assert_eq!(grant.is_some(), granted, "{name}");
    }
}

#[test]
fn a_shell_script_that_discards_git_work_is_not_granted() {
    let scratch = Scratch::new();
    for (at, (line, granted)) in [
        ("git status --short && git diff --stat", true),
        ("git log --oneline -n 5", true),
        ("git status >status.log 2>&1", true),
        ("git reset --hard>reset.log", false),
        ("git reset 2>&1 --hard", false),
        ("git reset >'reset log' --hard", false),
        ("git >|reset.log reset --hard", false),
        ("git clean &>clean.log -fd", false),
        ("git reset --hard", false),
        ("if true; then git -C 'my repo' reset --hard; fi", false),
        ("env A=1 /usr/bin/git clean -fd", false),
        ("sh -c 'git checkout -- .'", false),
        ("git re\\\nset --hard", false),
        ("rm -rf .git", false),
    ]
    .into_iter()
    .enumerate()
    {
        let script = scratch.write(
            &format!("scratch/git{at}.sh"),
            &format!("#!/bin/sh\n{line}\n"),
        );
        let grant = scratch.grant(&format!("bash {}", script.display()));
        assert_eq!(grant.is_some(), granted, "{line}");
    }
}
