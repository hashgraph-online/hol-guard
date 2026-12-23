use super::named_target;

#[test]
fn a_variable_in_a_target_is_read_as_a_path_word() {
    for (target, path) in [
        ("\"out/$h.txt\"", "out/named.txt"),
        ("out/$h.txt", "out/named.txt"),
        ("\"out/${h}.txt\"", "out/named.txt"),
        ("\"$OUT\"/$i.txt", "named/named.txt"),
        ("\"$OUT/$i.txt\"", "named/named.txt"),
        ("\"$log\"", "named"),
        ("out/${f##*/}.txt", "out/named.txt"),
        ("/tmp/rig.$$.log", "/tmp/rig.named.log"),
        ("\"$TMPDIR/rig.log\"", "named/rig.log"),
        ("\"$1\"", "named"),
    ] {
        let command = format!(
            "OUT=out; log=a.log; while read -r h i f; do ./rig run > {target}; done < names.txt"
        );
        assert_eq!(
            named_target(target, &command).as_deref(),
            Some(path),
            "{target}"
        );
    }
}

#[test]
fn a_target_the_text_shows_to_be_guarded_or_computed_is_left() {
    for target in [
        // No variable, or text that runs or matches something.
        "out.txt",
        "\"$(name)\"",
        "`name`",
        "$h*",
        "'$h'",
        "\"$h x\"",
        "$h:t",
        "$h[1]",
        "$!",
        "\"${!h}\"",
        "\"${h:=x}\"",
        "\"${h@P}\"",
        "\"$h",
        "-$h",
        // Names a program or shell reads, and hidden or credential files.
        "\"$HOME/$f\"",
        "\"$PATH\"",
        "\"$BASH_ENV\"",
        "\"$ZDOTDIR/x\"",
        "\"$d/.zshrc\"",
        "\"$d/.config/x\"",
        "\"$d/.env\"",
        "\"$d/id_rsa\"",
    ] {
        let command = format!("while read -r h d f; do ./rig run > {target}; done < names.txt");
        assert_eq!(named_target(target, &command), None, "{target}");
    }
}

#[test]
fn a_guarded_name_elsewhere_keeps_the_target_as_written() {
    for command in [
        "for f in ~/.zshrc; do ./rig >> \"$f\"; done",
        "for f in /home/me/.bashrc; do ./rig >> \"$f\"; done",
        "f=.profile; ./rig >> \"$f\"",
        "f=a; d=~; ./rig >> \"$f\"",
        "f=a; d=$HOME; ./rig >> \"$f\"",
        "f=a; d=${HOME}/bin; ./rig >> \"$f\"",
        "f=a; d=~/.config; ./rig >> \"$f\"",
        // Nothing in the command says what the name holds.
        "./rig > \"$f\"",
        "echo f; echo $f; ./rig > \"$f\"",
        "echo for x; ./rig f > \"$f\"",
        "df=a; f2=b; ./rig > \"$f\"",
        // An argument, a program's own setting, a child shell and a statement
        // that may not have run set nothing for the redirect.
        "echo f=a; ./rig > \"$f\"",
        "echo 'x; f=a'; ./rig > \"$f\"",
        "echo x # f=a\n./rig > \"$f\"",
        "cat <<E\nf=a\nE\n./rig > \"$f\"",
        "f=a ./rig > \"$f\"",
        "f=a | ./rig > \"$f\"",
        "f=a & ./rig > \"$f\"",
        "(f=a); ./rig > \"$f\"",
        "echo x | read f; ./rig > \"$f\"",
        "false && f=a; ./rig > \"$f\"",
        "true || f=a; ./rig > \"$f\"",
        "if false; then f=a; fi; ./rig > \"$f\"",
        // One branch sets it and another leaves it to the caller.
        "if false; then f=a; else :; fi; ./rig > \"$f\"",
        "if false; then f=a; elif true; then :; else f=b; fi; ./rig > \"$f\"",
        "if false; then f=a; elif true; then f=b; fi; ./rig > \"$f\"",
        "if a; then f=a; else if b; then f=b; fi; fi; ./rig > \"$f\"",
        "if a; then f=a; else true && f=b; fi; ./rig > \"$f\"",
        "if a; then f=a; else (f=b); fi; ./rig > \"$f\"",
        // The first use is real in double quotes and after `$'\''`.
        "echo \"it's $f\"; f=a; ./rig > \"$f\"",
        "cat <<E\ndon't\nE\n./rig > \"$f\"; f=a; echo 'x' \"$f\"",
        "echo $'\\''; ./rig > \"$f\"; f=a; echo 'x' \"$f\"",
        "for f in; do :; done; ./rig > \"$f\"",
        // A later statement fills the name with what the text does not show.
        "f=a; read f; ./rig > \"$f\"",
        "f=a; IFS= read -r x \"f\" < names.txt; ./rig > \"$f\"",
        "f=a; printf -v f %s \"$x\"; ./rig > \"$f\"",
        "f=a; for i in 1 2; do ./rig > \"$f\"; read -r f; done",
        "f=a; for i in 1 2; do ./rig > \"$f\"; if a; then read -r f; fi; done",
        "f=a; ./rig > \"$f\"; read -r f; ./rig > \"$f\"",
        "f=a; w() { ./rig > \"$f\"; }; w; read -r f; w",
        "f=a; command read f; ./rig > \"$f\"",
        "f=a; <names.txt read f; ./rig > \"$f\"",
        "f=a; if ! IFS= read -r f; then :; fi; ./rig > \"$f\"",
        "if a; then :; elif b; then f=a; else f=b; fi; ./rig > \"$f\"",
        "if a; then :; elif b; then if c; then f=a; else f=b; fi; else f=c; fi; ./rig > \"$f\"",
        // Quotes inside a word leave one word.
        "f=.\"\"zshrc; ./rig >> \"$f\"",
        "f=\".zsh\\\nrc\"; ./rig > \"$f\"",
        "f=.zsh\\\nrc; ./rig > \"$f\"",
        "f=a; for i in 1 2; do ./rig > \"$f\"; echo do; read f; done",
        "f=''.zsh'rc'; ./rig >> \"$f\"",
        "f=.zs\\hrc; ./rig >> \"$f\"",
        "f=${g:-.\"\"zshrc}; ./rig >> \"$f\"",
        // These print or name functions.
        "declare -p f=a; ./rig > \"$f\"",
        "typeset -xp f=a; ./rig > \"$f\"",
        "declare -F f=a; ./rig > \"$f\"",
        "export -f f=a; ./rig > \"$f\"",
        // The branch that uses the name is not the one that sets it.
        "if a; then f=a; else ./rig > \"$f\"; fi",
        "if a; then f=a; elif b; then ./rig > \"$f\"; fi",
        "if a; then f=a; elif b; then f=b; else ./rig > \"$f\"; fi",
        "./rig > \"$f\"; f=a",
        // A line of a file names the whole path, and the text shows none of it.
        "while IFS= read -r a f; do ./rig > \"$f\"; done < x",
        "cat x | while read -r f; do ./rig > \"$f\"; done",
        // What an expansion falls back to is a name the text shows.
        "f=${g:-.bashrc}; ./rig > \"$f\"",
        "f=${g:-~/.zshrc}; ./rig > \"$f\"",
        "for f in .git/config; do ./rig > \"$f\"; done",
        "for f in a/.ssh/authorized_keys; do ./rig > \"$f\"; done",
    ] {
        assert_eq!(named_target("\"$f\"", command), None, "{command}");
    }
    for command in [
        "f=a; cd ~/work/app; ./rig > \"$f\"",
        "f=a; d=$HOME/notes; ./rig > \"$f\"",
        "f=a; d=${HOME}/notes; ./rig > \"$f\"",
        "export f=a; ./rig > \"$f\"",
        "A=1 f=a; ./rig > \"$f\"",
        "declare -x f=a; ./rig > \"$f\"",
        "export -p f=a; ./rig > \"$f\"",
        "read f; f=a; ./rig > \"$f\"",
        "f=a; read -r g; ./rig > \"$f\"",
        "f=a; ./rig > \"$f\"; read f",
        "f=a; for i in 1 2; do ./rig > \"$f\"; done; read -r f",
        "f=a; echo read f; ./rig > \"$f\"",
        "if a; then f=a; elif b; then if c; then f=b; else f=c; fi; else f=d; fi; ./rig > \"$f\"",
        "f=a; printf '%s' \"$f\"; ./rig > \"$f\"",
        "if a; then f=a; ./rig > \"$f\"; else :; fi",
        "if a; then f=a; else f=b; ./rig > \"$f\"; fi",
        "f=$(date +%s); ./rig > \"$f\"",
        "f=$(rig name \"$(date)\") || exit 1; ./rig > \"$f\"",
        "mkdir -p out && f=out/a.txt && ./rig > \"$f\"",
        "f=\"out/a b.txt\"\n./rig > \"$f\"",
        "if [ -d out ]; then f=out/a; else f=a; fi; ./rig > \"$f\"",
        "f=a; for i in 1 2; do ./rig $i; done; ./rig > \"$f\"",
        "if a; then f=a; elif b; then f=b; else f=c; fi; ./rig > \"$f\"",
        "if a; then f=a; else if b; then f=b; else f=c; fi; fi; ./rig > \"$f\"",
        "if a; then f=a\nelse\n  f=b\nfi\n./rig > \"$f\"",
        // Text that spells the name uses nothing.
        "echo '$f'; f=a; ./rig > \"$f\"",
        "echo x # writes $f\nf=a; ./rig > \"$f\"",
        "echo \\$f; f=a; ./rig > \"$f\"",
        "echo \"\\$f\"; f=a; ./rig > \"$f\"",
        "f=${g:-out.txt}; ./rig > \"$f\"",
        "for f in a.txt b.txt; do ./rig > \"$f\"; done",
    ] {
        assert!(named_target("\"$f\"", command).is_some(), "{command}");
    }
    for command in [
        "while IFS= read -r a f; do ./rig > \"out/$f\"; done < x",
        "cat x | while read -r f; do ./rig > \"out/$f\"; done",
    ] {
        assert!(named_target("\"out/$f\"", command).is_some(), "{command}");
    }
    // A target that starts with its own folder takes no home path.
    let command = "f=a; ~/.local/bin/rig > \"out/$f\"";
    assert!(named_target("\"out/$f\"", command).is_some());
}

/// A fallback in the target, or a variable that holds the start of a hidden
/// name the target finishes, still names a startup file.
#[test]
fn a_startup_file_spelled_in_parts_is_left() {
    for (command, target) in [
        ("f=; ./rig >> \"${f:-.bashrc}\"", "\"${f:-.bashrc}\""),
        ("f=; ./rig >> \"${f:-~/.zshrc}\"", "\"${f:-~/.zshrc}\""),
        ("f=.bash; ./rig >> \"${f}rc\"", "\"${f}rc\""),
        ("d=x; f=$d/.zsh; ./rig >> \"${f}rc\"", "\"${f}rc\""),
        ("f=; ./rig >> \"${f:-.bash}rc\"", "\"${f:-.bash}rc\""),
        ("f=.; ./rig >> \"${f}bashrc\"", "\"${f}bashrc\""),
        ("f='.'; ./rig >> \"${f}notes\"", "\"${f}notes\""),
        ("f=.; g=bashrc; ./rig >> \"$f$g\"", "\"$f$g\""),
        ("f=; ./rig >> \"${f}.bashrc\"", "\"${f}.bashrc\""),
        ("f=; ./rig >> \"out/$f.zshrc\"", "\"out/$f.zshrc\""),
        (
            "for f in a .; do ./rig >> \"${f}bashrc\"; done",
            "\"${f}bashrc\"",
        ),
        ("f=${g:-.}; ./rig >> \"${f}notes\"", "\"${f}notes\""),
    ] {
        assert_eq!(named_target(target, command), None, "{command}");
    }
    for (command, target) in [
        ("f=.; ./rig > \"${f}/out.txt\"", "\"${f}/out.txt\""),
        ("f=./; ./rig > \"${f}out.txt\"", "\"${f}out.txt\""),
        (
            "f=.; ./rig > \"${f}/namednotes.txt\"",
            "\"${f}/namednotes.txt\"",
        ),
        ("f=a; ./rig > \"out/$f.txt\"", "\"out/$f.txt\""),
        ("f=a; ls .; ./rig > \"${f}_out.txt\"", "\"${f}_out.txt\""),
        ("f=a; ./rig --root=. > \"${f}_out.txt\"", "\"${f}_out.txt\""),
    ] {
        assert!(named_target(target, command).is_some(), "{command}");
    }
    let command = "f=; ./rig > \"${f:-out.txt}\"";
    assert!(named_target("\"${f:-out.txt}\"", command).is_some());
}

/// The word goes on after a closing quote, and its end can name a startup file.
#[test]
fn a_target_is_read_to_the_end_of_its_word() {
    for (target, reviewable) in [
        ("\"$OUT\"/a.txt", true),
        ("\"$OUT\"/$name.txt", true),
        ("\"$OUT\"$name.txt", true),
        ("\"out\"/a.txt", true),
        ("\"$OUT\"/.zshrc", false),
        ("\"$OUT\"/.config/fish/config.fish", false),
        ("\"$OUT\"/\".zshrc\"", false),
        ("\"$OUT\"/$(cat name)", false),
        ("\"$OUT\"/a\\ b", false),
    ] {
        let command =
            format!("OUT=out; while read -r name; do ./rig run >> {target}; done < names.txt");
        assert_eq!(
            super::super::super::literal_redirects_only(&command),
            reviewable,
            "{command}"
        );
    }
}

/// Sending the output to a file does not hide a command Guard always stops.
#[test]
fn a_stopped_command_keeps_its_stop_beside_a_redirect() {
    for target in ["out/a.txt", "\"out/$name\"", "\"$OUT\"/$name.txt"] {
        for (body, reviewable) in [
            ("hol-guard uninstall", false),
            ("hol-guard status", true),
            ("./rig run", true),
        ] {
            let command =
                format!("OUT=out; while read -r name; do {body} > {target}; done < names.txt");
            assert_eq!(
                super::super::super::literal_redirects_only(&command),
                reviewable,
                "{command}"
            );
        }
    }
}
