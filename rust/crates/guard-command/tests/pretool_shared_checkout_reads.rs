#![cfg(unix)]

//! Read-only looks an agent takes at a sibling checkout from its own
//! worktree: Git reads in the sibling followed by `;` and Git reads back
//! home, a `$HOME` path printed and resolved with `|| true`, a loop over the
//! files `find` lists, and an `rg --files` listing that names `..`. Each read
//! is allowed on its own, so the sequence is too, while a secret, a write or
//! a changed `HOME` in the same shape still reaches review.

use crate::pretool_sibling_sequence_reads::{check_with, decide_stamped, space, write};

fn strings(commands: &[&str]) -> Vec<String> {
    commands
        .iter()
        .map(|command| (*command).to_owned())
        .collect()
}

#[test]
fn git_reads_in_a_sibling_then_semicolon_git_reads_back_home_are_allowed() {
    let (space, _cleanup) = space("shared-semicolon-cd");
    let project = space.project.display();
    let sibling = space.sibling.display();
    check_with(
        decide_stamped,
        &space,
        &[
            format!("cd {sibling} && git status --short && git log --oneline -3; cd {project} && git status --short && ls -la && git log --oneline -3"),
            format!("cd {sibling} && git status --short; cd {project} && git status --short"),
        ],
        &[
            format!("cd {sibling} && git status --short; cd {project} && rm -rf ~/.ssh"),
            format!("cd {sibling} && git status --short; cd {project} && cat ~/.ssh/id_rsa"),
            format!("cd {sibling} && git config core.pager id; cd {project} && git log -1"),
        ],
    );
    // When the first `cd` fails, a relative `cd` after `;` runs from the
    // original directory, so a helper configured there keeps the review.
    let nested = space.project.join("src");
    std::fs::create_dir_all(&nested).unwrap();
    for arguments in [
        &["init", "--quiet"][..],
        &["config", "core.fsmonitor", "./synthetic-never-execute"][..],
    ] {
        let status = std::process::Command::new("git")
            .arg("-C")
            .arg(&nested)
            .args(arguments)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .status()
            .unwrap();
        assert!(status.success(), "git {arguments:?}");
    }
    std::fs::create_dir_all(space.sibling.join("src")).unwrap();
    check_with(
        decide_stamped,
        &space,
        &[],
        &[format!("cd {sibling} && git status; cd src && git status")],
    );
}

#[test]
fn a_home_path_printed_and_resolved_with_an_or_true_fallback_is_allowed() {
    let (space, _cleanup) = space("shared-home-variable");
    check_with(
        decide_stamped,
        &space,
        &strings(&[
            "pwd; printf 'HOME=%s\\n' \"$HOME\"; printf 'shared='; readlink -f \"$HOME/code/service-api\" 2>/dev/null || true",
            "echo \"HOME=$HOME\"; ls \"$HOME/code/service-api\"",
            "cat \"$HOME/code/service-api/README.md\" || true",
        ]),
        &strings(&[
            // A secret stays reviewed on either side of the fallback.
            "cat \"$HOME/.ssh/id_rsa\" || true",
            "false || cat \"$HOME/.ssh/id_rsa\"",
            "readlink -f \"$HOME/code/service-api\" || rm -rf \"$HOME/code/service-api\"",
            // A step that can change HOME before the read keeps the read
            // unprojected.
            "export HOME=/etc; cat \"$HOME/code/service-api/README.md\"",
            "HOME=/etc; cat \"$HOME/code/service-api/README.md\"",
            "printf -v HOME %s /etc; cat \"$HOME/code/service-api/README.md\"",
            "printf -vHOME /etc; cat \"$HOME/code/service-api/README.md\"",
            "read HOME; cat \"$HOME/code/service-api/README.md\"",
            "declare 'HOME=/etc'; cat \"$HOME/code/service-api/README.md\"",
            "eval 'HOME=/etc'; cat \"$HOME/code/service-api/README.md\"",
            "for HOME in /etc; do cat \"$HOME/code/service-api/README.md\"; done",
        ]),
    );
}

#[test]
fn a_loop_over_the_files_find_lists_reads_each_file() {
    let (space, _cleanup) = space("shared-find-loop");
    write(&space.project.join("README.md"), "# app\n");
    write(&space.project.join("src/main.js"), "console.log(1);\n");
    write(&space.project.join("src/lib/util.js"), "export {};\n");
    write(
        &space.project.join("scripts/check.sh"),
        "#!/bin/sh\necho ok\n",
    );
    write(&space.sibling.join("src/.env"), "SYNTHETIC_ONLY=fixture\n");
    let sibling = space.sibling.display();
    check_with(
        decide_stamped,
        &space,
        &[
            "cat README.md && echo --- && find src -type f && echo --- && for f in $(find src -type f); do echo \"== $f\"; cat \"$f\"; done; ls -la scripts 2>&1; git config user.name; git config user.email".to_owned(),
            "for f in $(find src -name '*.js' -type f); do wc -l \"$f\"; done".to_owned(),
        ],
        &[
            // A secret among the listed files keeps its review.
            format!("for f in $(find {sibling}/src -type f); do cat \"$f\"; done"),
            "for f in $(find ~/.ssh -type f); do cat \"$f\"; done".to_owned(),
            // A `find` that runs more than a listing stays opaque.
            "for f in $(find src -type f -exec rm {} +); do echo \"$f\"; done".to_owned(),
            "for f in $(find src -type f) ~/.ssh/id_rsa; do cat \"$f\"; done".to_owned(),
            // `find` lists the sibling's tree once the shell has moved there.
            format!("cd {sibling} && for f in $(find src -type f); do cat \"$f\"; done"),
            format!("\"c\"d {sibling} && for f in $(find src -type f); do cat \"$f\"; done"),
            format!("cp {sibling}/src/.env src/; for f in $(find src -type f); do cat \"$f\"; done"),
        ],
    );
}

#[test]
fn an_rg_files_listing_that_climbs_owes_what_the_directory_spelled_whole_owes() {
    let (space, _cleanup) = space("shared-rg-climb");
    write(&space.project.join("AGENTS.md"), "# agents\n");
    let parent = space.project.parent().unwrap().display();
    check_with(
        decide_stamped,
        &space,
        &[
            "printf 'project files\\n' && pwd && rg --files -g 'AGENTS.md' -g '!node_modules' -g '!vendor' . .. 2>/dev/null | head -80 && printf 'sibling\\n' && ls -la ~/code/service-api".to_owned(),
            "rg --files ..".to_owned(),
            // `--files` may follow the operand it lists.
            "rg .. --files".to_owned(),
            format!("rg --files {parent}"),
        ],
        &strings(&[
            // Content search over the parent reaches the sibling's `.env`.
            "rg -n TODO ..",
            "rg TODO .. -n",
            "rg --files --hidden ..",
            "rg --files -g '.env' ..",
            "rg --files ../../.ssh",
            "grep -rn TODO ..",
        ]),
    );
}

/// An edit in place as this system's `sed` spells it. The Mac's reads the word after a bare `-i`
/// as the backup's ending, so there the script would be taken for one and the edit asks.
const IN_PLACE: &str = if cfg!(target_os = "macos") {
    "-i.bak"
} else {
    "-i"
};

#[test]
fn a_loop_over_the_files_a_grep_filtered_find_lists_is_judged_file_by_file() {
    let (space, _cleanup) = space("shared-grep-loop");
    write(
        &space.project.join("src/batch.py"),
        "def _reset():\n    pass\n",
    );
    write(
        &space.project.join("docs/guide.rst"),
        "Call _reset first.\n",
    );
    write(&space.project.join("src/other.py"), "x = 1\n");
    write(&space.sibling.join("src/.env"), "SYNTHETIC_ONLY=_reset\n");
    let sibling = space.sibling.display();
    check_with(
        decide_stamped,
        &space,
        &strings(&[
            // The rename an agent ran across a small tree.
            &format!("for file in $(find . -type f \\( -name \"*.py\" -o -name \"*.rst\" \\) -exec grep -l \"_reset\" {{}} \\;); do\n  sed {IN_PLACE} 's/_reset\\b/_reset_impl/g' \"$file\"\ndone\n"),
            "for file in $(find src -type f -name '*.py' -exec grep -lF _reset {} +); do sed -i.bak 's/_reset/_reset_impl/g' \"$file\"; done",
            "for f in $(find docs -type f -exec grep -l _reset {} \\;); do cat \"$f\"; done",
        ]),
        &[
            // A secret the filter lists keeps its review.
            format!("for f in $(find {sibling}/src -type f -exec grep -l _reset {{}} \\;); do cat \"$f\"; done"),
            // `grep` still opens a secret it does not list.
            format!(
                "for f in $(find {sibling} -maxdepth 1 -type f -exec grep -l service {{}} \\;); do cat \"$f\"; done"
            ),
            // A grep the pass cannot read ahead stays opaque.
            "for f in $(find src -type f -exec grep -l '_re.et' {} \\;); do sed -i 's/a/b/' \"$f\"; done".to_owned(),
            "for f in $(find src -type f -exec grep -lr _reset {} \\;); do sed -i 's/a/b/' \"$f\"; done".to_owned(),
            "for f in $(find src -type f -exec sh -c 'grep -l _reset \"$1\"' _ {} \\;); do cat \"$f\"; done".to_owned(),
            "for f in $(find src -type f -exec grep -l _reset {} \\; -delete); do cat \"$f\"; done".to_owned(),
        ],
    );
}

#[test]
fn a_grep_filtered_rename_loop_after_cd_into_the_working_directory_is_allowed() {
    let (space, _cleanup) = space("shared-grep-loop-cd");
    write(
        &space.project.join("src/batch.py"),
        "def _reset():\n    pass\n",
    );
    write(&space.sibling.join("src/.env"), "SYNTHETIC_ONLY=_reset\n");
    let project = space.project.display();
    let sibling = space.sibling.display();
    check_with(
        decide_stamped,
        &space,
        // The rename an agent ran with its own directory spelled out first.
        &[format!(
            "cd {project} && for file in $(find src -type f -name '*.py' -exec grep -l _reset {{}} \\;); do sed {IN_PLACE} 's/_reset/_reset_impl/g' \"$file\"; done"
        )],
        // A `cd` anywhere else leaves the walk unread, and the secret there
        // keeps its review.
        &[format!(
            "cd {sibling} && for f in $(find src -type f -exec grep -l _reset {{}} \\;); do cat \"$f\"; done"
        )],
    );
}
