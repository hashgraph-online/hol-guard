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
        "while IFS= read -r a f; do ./rig > \"$f\"; done < x",
        "for f in a.txt b.txt; do ./rig > \"$f\"; done",
    ] {
        assert!(named_target("\"$f\"", command).is_some(), "{command}");
    }
    // A target that starts with its own folder takes no home path.
    let command = "f=a; ~/.local/bin/rig > \"out/$f\"";
    assert!(named_target("\"out/$f\"", command).is_some());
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
