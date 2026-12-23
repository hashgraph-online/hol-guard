use super::piped;

#[test]
fn a_read_over_listed_names_is_written_as_its_xargs_pipeline() {
    for (command, expected) in [
        (
            "wc -l $(git ls-files src)",
            "git ls-files src | xargs wc -l",
        ),
        (
            "cat \"$(ls -t docs/*.md | head -1)\" 2>/dev/null | head -20",
            "ls -t docs/*.md | head -1 | xargs cat 2>/dev/null | head -20",
        ),
        (
            "f=$(ls docs | head -1); tail -5 \"$f\" && echo \"read ${f}\"",
            "ls docs | head -1; ls docs | head -1 | xargs tail -5 && echo \"read listed-name\"",
        ),
        (
            "for f in $(git ls-files src); do echo \"== $f\"; wc -l < \"$f\"; done",
            "git ls-files src; echo \"== listed-name\"; git ls-files src | xargs wc -l",
        ),
        (
            "git ls-files src | while IFS= read -r f; do\n  head -3 \"$f\"\ndone | sort | tail -1",
            "git ls-files src; git ls-files src | xargs head -3 | sort | tail -1",
        ),
        (
            "for f in $(git ls-files src); do cat \"$f\"; ls docs; done | xargs cat",
            "git ls-files src; git ls-files src | xargs cat | xargs cat; ls docs | xargs cat",
        ),
        (
            "for f in $(ls src); do echo \"$f: $(wc -l < \"$f\" | tr -d ' ')\"; done",
            "ls src; ls src | xargs wc -l | tr -d ' '; echo \"listed-name: listed-name\"",
        ),
        (
            "for f in $(ls src); do [ -f \"$f\" ] && cat \"$f\"; done; pwd",
            "ls src; [ -f \"listed-name\" ] && ls src | xargs cat; pwd",
        ),
        (
            "for f in $(ls src); do n=$(wc -l < $f); printf '%s %s\\n' \"$n\" \"$f\"; done",
            "ls src; ls src | xargs wc -l; printf '%s %s\\n' \"listed-name\" \"listed-name\"",
        ),
    ] {
        assert_eq!(piped(command).as_deref(), Some(expected), "{command}");
    }
}

#[test]
fn the_same_loop_name_may_be_used_again_but_not_after_its_loop() {
    assert!(piped(
        "for f in $(ls src); do cat \"$f\"; done; for f in $(ls docs); do wc -l \"$f\"; done"
    )
    .is_some());
    assert!(piped("for f in $(ls src); do cat \"$f\"; done; cat \"$f\"").is_none());
}

#[test]
fn a_use_outside_the_grammar_is_not_rewritten() {
    for command in [
        // Nothing here reads a listed name.
        "echo \"$(ls src | head -1)\"",
        "d=$(date); echo \"$d\"",
        "wc -l src/one.ts",
        // The name is a program, a part of a word, or not the last word.
        "$(ls bin | head -1) --version",
        "for f in $(ls bin); do \"$f\" --version; done",
        "for f in $(ls docs); do cat \"docs/$f\"; done",
        // zsh reads `$f:h` as the folder of the name.
        "for f in $(ls docs); do echo \"$f:h $(wc -l < \"$f\")\"; done",
        "cp $(ls docs | head -1) out.md",
        "cat $(ls a) $(ls b)",
        // The name is written to, or moves or changes the shell.
        "for f in $(ls src); do echo x > \"$f\"; done",
        "for f in $(ls src); do wc -l \"$f\" >> out.txt; done",
        "for d in $(ls src); do cd \"$d\"; done",
        "for f in $(ls src); do command cd ..; cat \"$f\"; done",
        "for f in $(ls src); do builtin cd ..; cat \"$f\"; done",
        "for f in $(ls src); do chdir ..; cat \"$f\"; done",
        "for f in $(ls src); do noglob cd ..; cat \"$f\"; done",
        "for f in $(ls src); do c\"\"d ..; cat \"$f\"; done",
        "for f in $(ls src); do 'cd' ..; cat \"$f\"; done",
        "for f in $(ls src); do $m ..; cat \"$f\"; done",
        "f=$(ls src | head -1); cd docs; cat \"$f\"",
        "f=$(ls src | head -1); f=/etc/passwd; cat \"$f\"",
        "f=$(ls src | head -1); read f; cat \"$f\"",
        "f=$(ls src | head -1); eval \"cat $f\"",
        "PATH=$(ls src | head -1); cat \"$PATH\"",
        "for f in $(ls src); do cat \"$f\"; done > out.txt",
        // Text the shell evaluates.
        "for f in $(ls src); do printf '%d' \"$f\"; done",
        "for f in $(ls src); do printf \"$f\"; done",
        "for f in $(ls src); do printf -v name \"$f\"; done",
        "for f in $(ls src); do [ -v \"$f\" ] && cat \"$f\"; done",
        "for f in $(ls src); do [ \"-v\" \"$f\" = x ]; done",
        "for f in $(ls src); do [ '-v' \"$f\" ] && cat \"$f\"; done",
        "for f in $(ls src); do [ \"$f\" -eq 1 ] && cat \"$f\"; done",
        "for f in $(ls src); do [ -f $f ] && cat \"$f\"; done",
        "for f in $(ls src); do [ \"$f\" \"$f\" ] && cat \"$f\"; done",
        "for f in $(ls); do echo $f; done",
        "git ls-files | while read -r f; do [ -f \"a\"$f\"b\" ]; done",
        "for f in $(ls src); do cat \"a\"$f\"b\"; done",
        // A program that runs or edits what it is given, not a reader.
        "bash scripts/show-revision.sh $(git rev-parse HEAD | cut -c1-12)",
        "python3 tool.py $(git ls-files src)",
        "for f in $(git ls-files src); do node \"$f\"; done",
        // Not one plain listing.
        "cat $(cat list.txt)",
        "cat $(cd docs && ls)",
        "cat $(ls; echo /etc/passwd)",
        "cat $(ls $(pwd))",
        "cat $(ls \"$HOME\")",
        "cat `ls src`",
        // Constructs the scan does not model.
        "for f in $(ls src); do cat \"$f\" & done",
        "for f in $(ls src); do if true; then cat \"$f\"; fi; done",
        "(cat $(ls src))",
        "cat <(ls src) $(ls src)",
        "cat \"${f:-x}\" $(ls src)",
        "IFS=/; cat $(ls src)",
        // A quote in a comment does not hide the commands after it.
        "cat $(ls src) # '\nrm notes.md # '",
        "cat $(ls src);# '\nrm notes.md;# '",
        "for f in $(ls src); do cat \"$f\"",
        "for f in $(ls src); do cat '$f'; done; cat \"$g\"",
        // A later command may set the name to another path.
        "f=$(ls src | head -1); printf -v f %s /etc/passwd; cat \"$f\"",
        "f=$(ls src | head -1); printf -vf %s /etc/passwd; cat \"$f\"",
        "for f in $(ls src); do printf -v f %s /etc/passwd; cat \"$f\"; done",
        "f=$(ls src | head -1); printf -v \"f\" %s /etc/passwd; cat \"$f\"",
        "f=$(ls src | head -1); printf -v 'f[0]' %s /etc/passwd; cat \"$f\"",
        "f=$(ls src | head -1); printf \"-vf\" %s /etc/passwd; cat \"$f\"",
        "f=$(ls src | head -1); printf '-v'f %s /etc/passwd; cat \"$f\"",
        // Without a file `grep -r` and `ls` ignore standard input.
        "for f in $(ls docs); do grep -rn needle < \"$f\"; done",
        "for f in $(ls docs); do grep -n -d recurse needle < \"$f\"; done",
        "for f in $(ls docs); do grep '-r' needle < \"$f\"; done",
        "for f in $(ls docs); do grep \"--recursive\" needle < \"$f\"; done",
        "for f in $(ls docs); do grep \\-r needle < \"$f\"; done",
        "for f in $(ls docs); do ls < \"$f\"; done",
        // A loop's empty `IFS` does not cover another one.
        "echo 'while IFS= read '; IFS=/; for f in $(ls src); do cat \"$f\"; done",
        // A quoted `cd` still changes the folder.
        "n=$('cd' docs); cat $(ls src)",
        "n=$(\\cd docs); cat $(ls src)",
        // A substitution's `cd` stays in its own subshell.
        "n=$(cd docs); for f in $(ls src); do echo \"$f\"; done; cat note.txt",
        "n=$(cd docs) && echo \"$(cat config.txt)\" && for f in $(ls src); do echo \"$f\"; done",
        "n=$(pushd docs); cat $(ls src)",
    ] {
        assert_eq!(piped(command), None, "{command}");
    }
}
