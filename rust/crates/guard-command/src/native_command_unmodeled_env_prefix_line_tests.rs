//! Settings in front of a command on a later line are read the way the
//! same settings after `;` are.
use super::tests::{controls, decision, github};

const FAILED: &str = "native_command_extension_evaluation_failed";

#[test]
fn a_setting_on_a_later_line_reaches_the_review_its_semicolon_spelling_reaches() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "echo start\nNODE_OPTIONS=--max-old-space-size=4096 npx tsc --noEmit",
        "cd web &&\nNODE_OPTIONS=--max-old-space-size=4096 npx tsc --noEmit",
        "NODE_OPTIONS=--max-old-space-size=4096 npx tsc --noEmit\necho done",
        "echo start\n\n  NODE_OPTIONS=--max-old-space-size=4096 npx tsc --noEmit\necho done",
        "echo start\n(\nNODE_OPTIONS=--max-old-space-size=4096 npx tsc --noEmit\n)",
        "echo start\nPYTHONPATH=src python3 x.py",
        "echo \"two\nlines\"\nPYTHONPATH=src python3 x.py",
        // A heredoc body is input, so the line after its closing line is a
        // command of its own.
        "cat > notes.txt <<'EOF'\nit's a note\nEOF\nNODE_OPTIONS=--max-old-space-size=4096 npx tsc --noEmit",
        "cat <<EOF > notes.txt\nplain\nEOF\nCARGO_INCREMENTAL=0 cargo test -q\necho done",
    ] {
        let joined = joined(command);
        let (action, code) = decision(&controls, command);
        assert_ne!(code, FAILED, "{command:?}");
        assert_ne!(action, "block", "{command:?}: {code}");
        assert_ne!(action, "allow", "{command:?}: {code}");
        if !command.contains(['(', '"', '<']) {
            assert_eq!(
                (action, code),
                decision(&controls, &joined),
                "{command:?} against {joined:?}"
            );
        }
    }
}

#[test]
fn a_later_line_the_semicolon_spelling_blocks_still_blocks() {
    let controls = controls(github("enabled", None), false);
    for command in [
        // Settings that load code stay blocked on any line.
        "echo start\nNODE_OPTIONS=--require=./x.js node a.js",
        "echo start\nLD_PRELOAD=./x.so ls",
        // A destructive line after a reviewable one blocks the whole text.
        "echo start\nNODE_OPTIONS=--max-old-space-size=4096 npx tsc --noEmit\nrm -rf ~/notes",
        // A comment can hide a quote, so its line break is not read here.
        "# don't\nPYTHONPATH=src python3 x.py",
        // A heredoc reads as input only up to its closing line.
        "cat > notes.txt <<'EOF'\nline\nEOF\nLD_PRELOAD=./x.so ls",
        "cat > notes.txt <<'EOF'\nline\nEOF\nPYTHONPATH=src python3 x.py\nrm -rf ~/notes",
    ] {
        let (action, code) = decision(&controls, command);
        assert_eq!(action, "block", "{command:?}: {code}");
    }
}

/// The lines joined by `;`, or by a space after a trailing `&&`.
fn joined(command: &str) -> String {
    let mut out = String::new();
    for line in command
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        if !out.is_empty() {
            out.push_str(if out.ends_with("&&") { " " } else { "; " });
        }
        out.push_str(line);
    }
    out
}
