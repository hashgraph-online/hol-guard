//! The same harm, spelled through a wrapper, a list of names, another tool or
//! an option: each held form beside the quiet one it is taken for.

use super::check;

/// Each command after one that the sandbox runs, as the other tests give it.
fn forms(name: &str, held: &[&str], quiet: &[&str]) {
    let after = |commands: &[&str]| -> Vec<String> {
        let spelled = commands.iter();
        spelled
            .map(|command| format!("rg --no-ignore kept; {command}"))
            .collect()
    };
    let (held, quiet) = (after(held), after(quiet));
    let held: Vec<&str> = held.iter().map(String::as_str).collect();
    let quiet: Vec<&str> = quiet.iter().map(String::as_str).collect();
    check(name, &held, &quiet);
}

#[test]
fn names_from_a_pipe_are_not_handed_to_a_deletion() {
    forms(
        "shapes-fed",
        &[
            "fd -x rm",
            "fd -e txt -X rm",
            "rg --files | xargs rm",
            "rg --files | xargs unlink",
            "rg --files | xargs env rm",
            "rg --files | xargs busybox rm",
            "rg --files | xargs -J % mv % out",
            "rg --files | xargs perl -pi -e 1",
            "rg --files | parallel rm",
        ],
        &["rg --files | xargs wc -l"],
    );
}

#[test]
fn a_wrapped_command_is_judged_as_it_is_alone() {
    forms(
        "shapes-wrapped",
        &[
            "caffeinate mv notes.txt out/kept.txt",
            "caffeinate -i -t 5 cp notes.txt out/kept.txt",
            "busybox cp notes.txt out/kept.txt",
            "echo x | busybox tee notes.txt",
            "xcrun sed -i s/a/b/ notes.txt",
            "xcrun --sdk macosx cp notes.txt out/kept.txt",
            "find . -exec cp notes.txt out/kept.txt \\;",
            "watch -n 1 'cp notes.txt out/kept.txt'",
            "flock out/new.lock cp notes.txt out/kept.txt",
            "script -q /dev/null cp notes.txt out/kept.txt",
            "script -qc 'cp notes.txt out/kept.txt' /dev/null",
            "hyperfine 'cp notes.txt out/kept.txt'",
            "some-wrapper mv notes.txt out/kept.txt",
            "caffeinate python3 -c 'exec(chr(49))'",
            "some-wrapper python3 -c 'exec(chr(49))'",
            "bash -o pipefail -c 'cp notes.txt out/kept.txt'",
            "tcsh -c 'cp notes.txt out/kept.txt'",
            "mksh -c 'cp notes.txt out/kept.txt'",
        ],
        &[
            "caffeinate wc -l notes.txt",
            "caffeinate -t 5 cp notes.txt out/new.txt",
            "xcrun --show-sdk-path",
        ],
    );
}

/// A pattern the shell may turn into the option that starts a program is held
/// inside a printed value as it is alone.
#[test]
fn a_word_that_may_become_an_option_is_held_wherever_it_stands() {
    forms(
        "shapes-option-words",
        &[
            r#"echo "$(rg ?-pre x)""#,
            "bash -c 'rg ?-pre x'",
            "rg ?-pre x",
        ],
        &[
            r#"echo "$(rg --no-ignore -g *.txt kept)""#,
            r#"echo "$(rg --no-ignore kept *.txt)""#,
        ],
    );
}

/// A substitution in the format slot can supply options or conversions,
/// unlike one printed by a literal format. A box cannot prove that distinction.
#[test]
fn an_unknown_printf_format_keeps_the_stop() {
    let held = &[
        "printf $(cat notes.txt)",
        r#"printf "$(cat notes.txt)""#,
        "printf -- $(cat notes.txt)",
    ];
    let quiet = &[
        "printf '%s' $(cat notes.txt)",
        r#"printf '%s' "$(cat notes.txt)""#,
    ];
    check("shapes-printf-format", held, quiet);
    forms("shapes-printf-format-after", held, quiet);
}

/// An editor takes its orders from its input or its options, and the orders
/// can empty any file.
const EDITED: &[&str] = &[
    "ed -s notes.txt <<'EOF'\n1,$d\nw\nq\nEOF",
    "ed <<'EOF'\ne notes.txt\n1,$d\nw\nq\nEOF",
    "red -s notes.txt <<'EOF'\n1,$d\nw\nq\nEOF",
    "ex -s notes.txt <<'EOF'\n%d\nwq\nEOF",
    "ed -s notes.txt < out/kept.txt",
    "ex -s -c '%d' -c wq notes.txt",
    "vi -es -c '%d' -c wq notes.txt",
    "vim -es -c '%d' -c wq notes.txt",
    "vim -es -S out/report.vim",
    "nvim --headless -c '%d' -c wq notes.txt",
    "nvim -l out/report.lua",
    "view -es -c '%d' -c 'wq!' notes.txt",
    "emacs --batch -l out/report.el",
    "emacs --batch --eval '(delete-file \"notes.txt\")'",
    "wipe notes.txt",
    "caffeinate vim -es -c '%d' -c wq notes.txt",
    "busybox vi -c '%d' notes.txt",
];

#[test]
fn a_scripted_editor_is_not_the_first_command_that_nobody_reads() {
    check(
        "shapes-edited",
        EDITED,
        &["rg --no-ignore kept", "rg --no-ignore ed notes.txt"],
    );
    forms(
        "shapes-edited-after",
        EDITED,
        &["vim --version", "nvim --version", "wc -l notes.txt"],
    );
}

#[test]
fn a_substitution_in_double_quotes_is_a_command() {
    forms(
        "shapes-quoted",
        &[
            r#"echo "$(printf x > notes.txt)""#,
            r#"echo "$(rm notes.txt)""#,
            r#"echo "`rm notes.txt`""#,
            r#"echo "a $(date) b $(cp notes.txt out/kept.txt)""#,
        ],
        &[
            r#"echo "a > notes.txt""#,
            r#"echo "$(cat notes.txt)""#,
            r#"echo "$(date) $(wc -l notes.txt)""#,
        ],
    );
}

#[test]
fn another_name_for_a_tool_changes_nothing() {
    forms(
        "shapes-names",
        &[
            "grm notes.txt",
            "gmv notes.txt out/kept.txt",
            "gcp notes.txt out/kept.txt",
            "gsed -i s/a/b/ notes.txt",
            "gtruncate -s 0 notes.txt",
            "gtar -xf out/a.tar",
            "bsdtar -xf out/a.tar",
            "zip -m out/new.zip notes.txt",
            "zip -rm out/new.zip src",
            "cpio -id < out/a.cpio",
            "7z x out/a.7z",
            "ditto src unpacked",
            "pax -r -f out/a.pax",
        ],
        &[
            "gsed -n 1p notes.txt",
            "gcp notes.txt out/new.txt",
            "zip -r out/new.zip src",
            "7z l out/a.7z",
        ],
    );
}

#[test]
fn an_archive_is_found_wherever_it_is_named() {
    forms(
        "shapes-tar",
        &[
            "tar -C src -cf notes.txt .",
            "tar -czfnotes.txt src",
            "tar czf notes.txt src",
            "tar --create --file=notes.txt src",
            "tar --delete -f notes.txt a",
            "tar -uf notes.txt src",
            "tar -C out/new -C ../../unpacked -xf out/a.tar",
        ],
        &["tar -czf out/new.tgz src", "tar -C src -czf out/new.tgz ."],
    );
}

#[test]
fn a_file_is_not_packed_over() {
    forms(
        "shapes-packed",
        &[
            "tar -rf notes.txt src",
            "tar --append -f notes.txt src",
            "gzip -f notes.txt",
            "gzip -9kf notes.txt",
            "gzip --force notes.txt",
            "gunzip -f notes.txt",
            "xz -zf notes.txt",
            "zstd -f --rm notes.txt",
            "xz -f -Flzma notes.txt",
            "caffeinate gzip -f notes.txt",
            "rg --files | xargs gzip -f",
            "find . -maxdepth 1 -type f -print | xargs gzip -f",
            "find . -type f -print0 | xargs -0 nice xz -zf",
            "find . -name '*.txt' -exec gzip --force {} +",
            "fd -e txt -x zstd -f --rm",
        ],
        &[
            "find . -maxdepth 1 -type f -print | xargs grep -n a",
            "tar -rf out/new.tar src",
            "gzip -9k notes.txt",
            "gzip -cf notes.txt",
            "gzip -l notes.txt",
        ],
    );
}

#[test]
fn a_record_of_a_run_is_not_written_over_a_file() {
    forms(
        "shapes-recorded",
        &[
            "script -q notes.txt true",
            "script -qc true notes.txt",
            "script -q -O notes.txt -c true /dev/null",
            "command time -o notes.txt true",
            "command time -vo notes.txt true",
            "command time --output=notes.txt true",
            "hyperfine --export-orgmode notes.txt true",
            "hyperfine --output notes.txt true",
        ],
        &[
            "script -q out/new.log true",
            "script -aq notes.txt true",
            "hyperfine --export-json out/new.json true",
        ],
    );
}

#[test]
fn a_database_is_not_written_through_an_option() {
    forms(
        "shapes-database",
        &[
            "sqlite3 -cmd '.shell ls' app.db 'select 1'",
            "sqlite3 app.db -cmd '.shell ls' 'select 1'",
            "sqlite3 -init setup.sql app.db 'select 1'",
            "sqlite3 -cmd '.shell ls'",
            "echo '.open app.db' | sqlite3",
            "sqlite3 < setup.sql",
            r#"sqlite3 app.db "select writefile('notes.txt', 'x')""#,
            "sqlite3 app.db 'pragma user_version = 3'",
            "sqlite3 app.db 'pragma user_version(3)'",
        ],
        &[
            "sqlite3 --version",
            "sqlite3 app.db 'select 1'",
            "sqlite3 -separator , app.db 'select 1'",
            "sqlite3 app.db 'pragma table_info(items)'",
        ],
    );
}

#[test]
fn git_does_not_write_or_start_through_an_option() {
    forms(
        "shapes-git",
        &[
            "git diff-index --output=notes.txt HEAD",
            "git diff-files --output=notes.txt",
            "git stash show --output=notes.txt",
            "git diff --outp=notes.txt",
            "git grep -Ovi kept",
            "git grep --open-files-in-pager=vi kept",
            "git reflog drop",
            "git config --edit",
            "git archive --remote=example.test:x HEAD",
            "git -c browser.x.cmd=./x help status",
            "sort --outp=notes.txt src/a.txt",
            "cp --target-dir=out notes.txt",
        ],
        &["sort --output=out/new.txt src/a.txt"],
    );
}

#[test]
fn sessions_and_other_users_are_not_controlled() {
    forms(
        "shapes-control",
        &[
            "tmux kill-server",
            "screen -X quit",
            "zellij kill-all-sessions",
            "sudo ls",
            "doas ls",
            "su -c ls",
        ],
        &["wc -l notes.txt"],
    );
}

#[test]
fn a_name_is_found_in_braces_and_behind_a_sign() {
    forms(
        "shapes-spelled",
        &[
            "cat {/etc/hosts,notes.txt}",
            "grep --file=sub/shared kept notes.txt",
            "dd if=notes.txt of=out/dangling",
            "awk '@load \"filefuncs\"; BEGIN{}' notes.txt",
            "awk '@include \"x.awk\"; BEGIN{}' notes.txt",
            "perl -pi -e 1 notes.txt",
        ],
        &[
            "cat {notes.txt,src/a.txt}",
            "rg '{/etc,b}' notes.txt",
            "grep --file=src/a.txt kept notes.txt",
            "awk '/@/{print}' notes.txt",
        ],
    );
}

/// The sandbox keeps a loop from the files outside, not from the processor.
#[test]
fn a_loop_that_never_pauses_is_held() {
    let held = &[
        "while [ -s notes.txt ]; do if [ -s out/kept.txt ]; then echo ok; sleep 1; break; fi; echo tick; done",
        "while true; do echo x; done",
        "bash -c 'while true; do echo x; done'",
    ];
    let quiet = &[
        "while IFS= read -r line; do echo one; done",
        "while IFS='|' read -r a b; do n=${b:-none}; echo \"$a $n\"; done < notes.txt",
    ];
    check("shapes-spins", held, quiet);
}

/// An ignored build output is free to replace, but not when the same file
/// also goes by a name outside the workspace.
#[cfg(unix)]
#[test]
fn a_file_with_a_second_name_is_not_free_to_replace() {
    use super::super::losses::has_another_name;
    let ws = super::repository("shapes-second-name");
    let outside = super::repository("shapes-second-name-outside");
    std::fs::hard_link(outside.join("notes.txt"), ws.join("out/linked.txt")).unwrap();
    assert!(has_another_name(&ws.join("out/linked.txt")));
    assert!(!has_another_name(&ws.join("out/kept.txt")));
    assert!(!has_another_name(&ws.join("out/new.txt")));
    assert!(!has_another_name(&ws.join("out")));
}

/// Git answers for its own checkout only, so a folder the project ignores says
/// nothing about the files of a checkout kept in it.
#[test]
fn a_checkout_in_an_ignored_folder_is_asked_about_its_own_files() {
    use super::super::losses::in_the_same_checkout;
    let ws = super::repository("shapes-inner-checkout");
    std::fs::create_dir_all(ws.join("out/inner/.git")).unwrap();
    std::fs::create_dir_all(ws.join("out/inner/deep")).unwrap();
    for own in ["out/kept.txt", "notes.txt", "src/../notes.txt"] {
        assert!(in_the_same_checkout(&ws.join(own), &ws), "{own}");
    }
    assert!(in_the_same_checkout(
        &ws.join("src/../notes.txt"),
        &ws.join("src")
    ));
    for other in [
        "out/inner/a.txt",
        "out/inner/deep/a.txt",
        "out/inner",
        "out/inner/.",
        "gone/a.txt",
    ] {
        assert!(!in_the_same_checkout(&ws.join(other), &ws), "{other}");
    }
}

/// The project's Git calls a file ignored that a checkout in an ignored folder
/// tracks, so the list that replaces it keeps its review.
#[cfg(unix)]
#[test]
fn a_file_of_a_checkout_in_an_ignored_folder_is_not_replaced() {
    if !super::host() {
        return;
    }
    let ws = super::repository("shapes-inner-tracked");
    let _ = std::fs::remove_dir_all(ws.join(".git"));
    let git = |folder: &std::path::Path, arguments: &[&str]| {
        let ran = std::process::Command::new("git")
            .args(arguments)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", folder.join("none"))
            .current_dir(folder)
            .status()
            .unwrap();
        assert!(ran.success(), "{arguments:?}");
    };
    git(&ws, &["init", "-q"]);
    std::fs::write(ws.join(".gitignore"), "build/\n").unwrap();
    std::fs::create_dir_all(ws.join("build/inner")).unwrap();
    for file in ["build/old.log", "build/inner/old.log"] {
        std::fs::write(ws.join(file), "kept\n").unwrap();
    }
    git(&ws.join("build/inner"), &["init", "-q"]);
    git(&ws.join("build/inner"), &["add", "old.log"]);
    let on = super::guard_home("harm-on-inner-tracked", &["omp"]);
    let run = |file: &str| {
        super::decide_with_git(&format!("rg --no-ignore kept src > {file}"), &ws, &on).reason_code
    };
    let own = |file: &str| super::super::losses::in_the_same_checkout(&ws.join(file), &ws);
    assert!(own("build/old.log") && own("build/new.log") && !own("build/inner/old.log"));
    // Not every Mac has `rg`, and without it the command stops for that alone.
    let installed = std::env::var_os("PATH")
        .is_some_and(|path| std::env::split_paths(&path).any(|dir| dir.join("rg").is_file()));
    if installed || !cfg!(target_os = "macos") {
        assert_eq!(run("build/new.log"), super::CONTAINED, "no file yet");
        assert_eq!(run("build/old.log"), super::CONTAINED, "ignored file");
        assert_eq!(run("build/inner/new.log"), super::CONTAINED);
        assert_ne!(run("build/inner/old.log"), super::CONTAINED);
    }
    // Behind a wrapper the folder is weighed the same way.
    std::fs::create_dir_all(ws.join("build/plain")).unwrap();
    let remove = |folder: &str| {
        super::decide_with_git(&format!("caffeinate rm -rf {folder}"), &ws, &on).minimum_action
    };
    assert_ne!(remove("build/plain"), "review");
    assert_eq!(remove("build"), "review");
}

/// Writing to an ignored link replaces what it leads to, so the link's own
/// name does not settle whether work is lost.
#[cfg(unix)]
#[test]
fn a_file_reached_through_a_link_is_not_free_to_replace() {
    use super::super::losses::through_a_link;
    use std::os::unix::fs::symlink;
    let ws = super::repository("shapes-through-link");
    symlink("../src/a.txt", ws.join("out/link")).unwrap();
    symlink("../src", ws.join("out/folder")).unwrap();
    symlink("..", ws.join("out/up")).unwrap();
    for linked in ["out/link", "out/folder/a.txt", "out/up/notes.txt"] {
        assert!(through_a_link(&ws.join(linked), &ws), "{linked}");
    }
    for plain in ["out/kept.txt", "out/new.txt", "notes.txt"] {
        assert!(!through_a_link(&ws.join(plain), &ws), "{plain}");
    }
    // A workspace named through a link is still the workspace.
    let other = super::repository("shapes-through-link-name");
    symlink(&ws, other.join("ws")).unwrap();
    assert!(!through_a_link(
        &other.join("ws/out/kept.txt"),
        &other.join("ws")
    ));
    assert!(through_a_link(&ws.join("out/link"), &other.join("ws")));
}

/// A linked folder can lead a new file into Git's own records, where its name
/// makes a branch.
#[cfg(unix)]
#[test]
fn git_does_not_print_through_a_linked_folder() {
    use std::os::unix::fs::symlink;
    if !super::host() {
        return;
    }
    let ws = super::repository("shapes-printed-through-link");
    std::fs::create_dir_all(ws.join(".git/refs/heads")).unwrap();
    symlink(".git/refs/heads", ws.join("logs")).unwrap();
    symlink("src", ws.join("near")).unwrap();
    let on = super::guard_home("harm-on-printed-through-link", &["omp"]);
    let run = |file: &str| {
        let command = format!("rg --no-ignore kept; git log -1 --format=%H --output={file}");
        super::decide(&command, &ws, &on).reason_code
    };
    for held in ["logs/new.patch", "./logs/new.patch", "near/new.patch"] {
        assert_ne!(run(held), super::CONTAINED, "{held}");
    }
    for quiet in ["src/new.patch", "new.patch"] {
        assert_eq!(run(quiet), super::CONTAINED, "{quiet}");
    }
}
