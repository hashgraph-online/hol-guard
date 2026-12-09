//! A heredoc that only feeds data, beside a substitution whose commands are
//! named in the text, reaches the review card each of them reaches alone.
use super::tests::{controls, decision, github};

const FAILED: &str = "native_command_extension_evaluation_failed";

#[test]
fn a_data_heredoc_beside_a_named_substitution_reaches_review() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "cat > notes.txt <<'EOF'\nline\nEOF\nout=$(cargo test 2>&1); echo \"$out\" | tail -3",
        "cat > notes.txt <<'EOF'\nline\nEOF\necho \"$(git log -1 --format=%h)\" | tail -3",
        "cat > notes.txt <<'EOF'\nline\nEOF\ngit log -1 $(git rev-parse HEAD)",
        "cat <<'EOF' > notes.md\n# Title\nEOF\nwc -l \"$(pwd)/notes.md\"",
        "v=$(git rev-parse --short HEAD); cat > notes.txt <<'EOF'\nrelease notes\nEOF\necho \"$v\"",
        "cat > notes.txt <<EOF\nplain line\nEOF\nfor i in 1 2; do out=$(cargo test 2>&1); echo \"$out\" | tail -1; done",
        "python3 - <<'EOF'\nprint(1)\nEOF\ngit log -1 $(git rev-parse HEAD)",
        // A substitution that closed before the heredoc encloses nothing.
        "v=$(\ngit rev-parse --short HEAD\n)\ncat > notes.txt <<'EOF'\nnotes\nEOF\necho \"$v\"",
        "v=\"$(git rev-parse --short HEAD)\"; cat > notes.txt <<'EOF'\nnotes (draft)\nEOF\necho \"$v\"",
    ] {
        let (action, code) = decision(&controls, command);
        assert_ne!(code, FAILED, "{command}");
        assert_ne!(action, "block", "{command}: {code}");
        assert_ne!(action, "allow", "{command}: {code}");
    }
}

#[test]
fn a_heredoc_beside_a_substitution_it_cannot_bound_keeps_its_evaluation_failure() {
    let controls = controls(github("enabled", None), false);
    for command in [
        // The output runs as a program.
        "cat > a.txt <<'EOF'\nx\nEOF\n$(cat a.txt)",
        // An unquoted body expands its own substitution.
        "cat > a.txt <<EOF\n$(id)\nEOF\necho $(date)",
        // Quotes in an unquoted body are plain characters, so the backtick
        // inside them still runs.
        "cat > a.txt <<EOF\n'`rm -rf ./build`'\nEOF\necho $(date)",
        "cat <<EOF\n'`rm -rf ./build`'\nEOF\ngit log -1 $(git rev-parse HEAD)",
        "cat <<EOF\n'`rm -rf ./build`'\nEOF",
        // The heredoc feeds a shell, which runs its body.
        "bash <<'EOF'\nrm -rf ~/notes\nEOF\necho $(date)",
        "sh -s <<'EOF'\nrm -rf ~/notes\nEOF\necho $(date)",
        // A heredoc opened inside a substitution feeds whatever runs there.
        "x=$(sh <<'EOF'\nrm -rf ~/notes\nEOF\n); echo $x",
        "echo $(bash <<'EOF'\nrm -rf ~/notes\nEOF\n)",
        // The substitution opens on an earlier line than the heredoc.
        "x=$(\ncat <<'EOF'\nrm -rf ~/notes\nEOF\n); echo $x",
        "x=$(\nsh <<'EOF'\nrm -rf ~/notes\nEOF\n); echo $(date)",
        "x=`\nsh <<'EOF'\nrm -rf ~/notes\nEOF\n`; echo $(date)",
        "x=$(\npython3 - <<'EOF'\nprint(1)\nEOF\n); echo $(date)",
        "x=\"$(\necho ')'\nsh <<'EOF'\nrm -rf ~/notes\nEOF\n)\"; echo $(date)",
        // `<<'E'O` closes on `EO`, so the `$(id)` line runs in the shell.
        "cat <<'E'O\nEO\n$(id)\nE",
        "cat <<E'O'\nE\n$(id)\nEO",
        // The output names the file the heredoc writes.
        "cat > $(cat name.txt) <<'EOF'\nx\nEOF",
        // The output becomes code for an interpreter.
        "cat > a.txt <<'EOF'\nx\nEOF\nbash -c \"$(cat a.txt)\"",
        // An exported value a contributed program reads from its environment.
        "cat > a.txt <<'EOF'\nx\nEOF\nexport GH_REPO=$(cat a.txt); gh pr list",
    ] {
        // A stricter reason that won first is a block as well.
        let (action, code) = decision(&controls, command);
        assert!(
            code == FAILED || action == "block",
            "{command}: {action} {code}"
        );
    }
    // The export refusal above is the same one the text without a heredoc
    // reaches, not something the heredoc added.
    let command = "export GH_REPO=$(cat a.txt); gh pr list";
    assert_eq!(decision(&controls, command).1, FAILED, "{command}");
}
