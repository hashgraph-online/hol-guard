//! `rg -l --null old src | xargs -0 sed -i 's/old/new/g'` is the rename
//! `find -exec sed` makes, so it runs in the same workspace sandbox; a script
//! that executes, reads a script file or adds a file operand keeps its
//! review, and so do names `xargs` would split at blanks and quotes.
use super::workspace_contained_tests::{host, reason, workspace, CONTAINED};

#[test]
fn a_listed_rename_through_xargs_sed_runs_in_the_workspace_sandbox() {
    let ws = workspace("xargs-sed", true);
    for command in [
        "rg -l --null '_reset' tests | xargs -0 sed -i 's/_reset/_reset_impl/g'",
        "grep -rlZ '_reset' tests benchmarks | xargs -0 sed -i 's/_reset/_reset_impl/g'",
        "grep -rl --null old src | xargs --null sed -i -e 's/old/new/g'",
        "rg -l --null old src | xargs -0 -r sed -i.bak 's/\\bold\\b/new/g'",
        "rg -l --null old src | xargs -0 sed -i '' 's/old/new/g'",
        "rg -l --null --glob '*.py' old . | xargs -0 sed -i 's/old/new/g'",
    ] {
        let got = reason("omp", command, &ws, true);
        if host() {
            assert_eq!(got, CONTAINED, "{command}");
        } else {
            assert_ne!(got, CONTAINED, "{command}");
        }
    }
    let _ = std::fs::remove_dir_all(ws);
}

#[test]
fn an_xargs_edit_the_screens_cannot_bound_keeps_its_review() {
    let ws = workspace("xargs-sed-review", true);
    for command in [
        "rg -l --null x src | xargs -0 sed -i 's/a/b/e'",
        "rg -l --null x src | xargs -0 sed -i -e 's/a/b/' -e 'e rm tracked.txt'",
        "rg -l --null x src | xargs -0 sed -i -f edits.sed",
        "rg -l --null x src | xargs -0 -I{} sed -i 's/a/b/' {}",
        "rg -l --null x src | xargs -0 sh -c 'sed -i s/a/b/ \"$@\"' _",
        "rg -l --null x src | xargs -0 perl -pi -e 's/a/b/e'",
        "rg -l --null x src | xargs -0 sed -i 's/a/b/' ~/.bashrc",
        "rg -l --null x src | xargs -0 sed -i '' ./*",
        // The names reach the whole workspace, as `find . -exec sed` does.
        "rg -l --null x . | xargs -0 sed -i 's/a/b/'",
        "grep -rlZ x ./ | xargs -0 sed -i 's/a/b/'",
        "grep -rlZ --include='*.rs' --include='*' x . | xargs -0 sed -i 's/a/b/'",
        "rg -l --null --glob '!*.md' x . | xargs -0 sed -i 's/a/b/'",
        "rg -l --null --glob '**/*' x . | xargs -0 sed -i.bak 's/a/b/'",
        "rg -l --null --glob 'src/**' x . | xargs -0 sed -i 's/a/b/'",
        // Names split at blanks and quotes could hand sed a listed file's
        // name as another option or script.
        "rg -l '_reset' tests | xargs sed -i 's/_reset/_reset_impl/g'",
        "grep -rl x src | xargs sed -i 's/a/b/'",
        "rg -l --null x src | xargs sed -i 's/a/b/'",
        "rg -l x src | xargs -0 sed -i 's/a/b/'",
        // No root of its own, or no listing search at all, feeds the names.
        "rg -l --null x | xargs -0 sed -i 's/a/b/'",
        "cat names.txt | xargs sed -i 's/a/b/'",
        "echo ../outside.py | xargs sed -i 's/a/b/'",
    ] {
        assert_ne!(reason("omp", command, &ws, true), CONTAINED, "{command}");
    }
    let _ = std::fs::remove_dir_all(ws);
}
