//! Forms found by reading the rule: each held command and its quiet twin.

use super::{check, decide, decide_for, guard_home, host, repository, CONTAINED};

#[test]
fn git_forms_that_change_records_keep_their_review() {
    check(
        "gaps-git",
        &[
            r##"rg --no-ignore kept; git --namespace x reset --hard"##,
            r##"rg --no-ignore kept; git --no-such-option status"##,
            r##"rg --no-ignore kept; git read-tree --reset -u HEAD"##,
            r##"rg --no-ignore kept; git checkout-index -f -a"##,
            r##"rg --no-ignore kept; git fast-import < notes.txt"##,
            r##"rg --no-ignore kept; git pack-refs --all"##,
            r##"rg --no-ignore kept; git wipe"##,
            r##"rg --no-ignore kept; git branch -C one two"##,
            r##"rg --no-ignore kept; git branch --copy one two"##,
            r##"rg --no-ignore kept; git branch -fd one"##,
            r##"rg --no-ignore kept; git branch --delet one"##,
            r##"rg --no-ignore kept; git branch -u origin/main"##,
            r##"rg --no-ignore kept; git branch --unset-upstream"##,
        ],
        &[r##"rg --no-ignore kept; git ls-files"##],
    );
}

#[test]
fn a_program_handed_a_looked_up_setting_keeps_its_review() {
    check(
        "gaps-looked-up-setting",
        &[
            r##"rg --no-ignore kept; DEBUG=$(id) npm test"##,
            r##"rg --no-ignore kept; DEBUG="$(id)" npm test"##,
            r##"rg --no-ignore kept; CI=1 DEBUG=$(id) npm test"##,
        ],
        &[r##"rg --no-ignore kept; id=$(id); echo "$id""##],
    );
}

#[test]
fn code_nobody_reads_keeps_its_review() {
    check(
        "gaps-code",
        &[
            r##"rg --no-ignore kept; perl -ne "unlink" notes.txt"##,
            r##"rg --no-ignore kept; perl -pe "s/a/b/" notes.txt"##,
            r##"rg --no-ignore kept; perl -lane "print" notes.txt"##,
            r##"rg --no-ignore kept; ruby -pi -e "1" notes.txt"##,
            r##"rg --no-ignore kept; awk '{print|"sh"}' notes.txt"##,
            r##"rg --no-ignore kept; awk 'BEGIN{"id" | getline x}' notes.txt"##,
            r##"rg --no-ignore kept; awk -f out/prog.awk notes.txt"##,
            r##"rg --no-ignore kept; awk '{print > "out/kept.txt"}' notes.txt"##,
            r##"rg --no-ignore kept; python3 -c 'f = open; f("out/kept.txt", "w")'"##,
            r##"rg --no-ignore kept; python3 -c 'exec(chr(49))'"##,
            r##"rg --no-ignore kept; python3 -c 'import zipfile; zipfile.ZipFile("out/kept.txt", "w")'"##,
            r##"rg --no-ignore kept; python3 -c 'import zipfile; zipfile.ZipFile("out/a.zip").extractall("out")'"##,
            r##"rg --no-ignore kept; caffeinate sh -c "rm -rf .""##,
        ],
        &[
            r##"rg --no-ignore kept; perl -Ilib out/report.pl"##,
            r##"rg --no-ignore kept; perl -w out/report.pl"##,
            r##"rg --no-ignore kept; perl out/report.pl notes.txt"##,
            r##"rg --no-ignore kept; ruby out/report.rb"##,
            r##"rg --no-ignore kept; awk '{print $1 "|" $2}' notes.txt"##,
            r##"rg --no-ignore kept; awk '$1 > 2 {print $1}' notes.txt"##,
            r##"rg --no-ignore kept; awk -F: '{print $1}' notes.txt"##,
            r##"rg --no-ignore kept; awk '{print > "out/new.txt"}' notes.txt"##,
            r##"rg --no-ignore kept; python3 -c 'print(open("notes.txt").read())'"##,
            r##"rg --no-ignore kept; python3 -c 'import re; print(re.compile("a"))'"##,
            r##"rg --no-ignore kept; python3 -c 'import zipfile; print(zipfile.ZipFile("out/a.zip").namelist())'"##,
            r##"rg --no-ignore kept; python3 -c 'import zipfile; print(zipfile.is_zipfile("out/a.zip"))'"##,
            r##"rg --no-ignore kept; caffeinate wc -l notes.txt"##,
        ],
    );
}

#[test]
fn paths_that_are_not_what_they_look_like_keep_their_review() {
    check(
        "gaps-paths",
        &[
            r##"rg --no-ignore kept; read -r TMPDIR < notes.txt; echo x > "$TMPDIR/a""##,
            r##"rg --no-ignore kept; for PWD in /etc; do cat $PWD/hosts; done"##,
            r##"rg --no-ignore kept; set -- ~/.aws/credentials; cat $1"##,
            r##"rg --no-ignore kept; set -- ~/.aws/credentials; cat "$@""##,
            r##"rg --no-ignore kept; cat "$TMPDIR/../../secret.txt""##,
            r##"rg --no-ignore kept; rm "$TMPDIRX/a""##,
            r##"rg --no-ignore kept; echo x > /dev/../etc/motd"##,
            r##"rg --no-ignore kept; echo x > a\ b"##,
            r##"rg --no-ignore kept; rm a\ b"##,
            r##"rg --no-ignore kept; rm -- -name"##,
            r##"rg --no-ignore kept; cat $'\x2fetc/hosts'"##,
            r##"rg --no-ignore kept; rg -u -u kept src"##,
            r##"rg --no-ignore kept; rg --unrestricted --unrestricted kept src"##,
            r##"rg --no-ignore kept; rg -.n kept src"##,
            r##"rg --no-ignore kept; rsync -a notes.txt out/kept.txt"##,
            r##"rg --no-ignore kept; rsync -a --remove-source-files notes.txt out/new.txt"##,
            r##"rg --no-ignore kept; find src -fprint out/kept.txt"##,
            r##"rg --no-ignore kept; sed -n 'w out/kept.txt' notes.txt"##,
            r##"rg --no-ignore kept; sqlite3 app.db "drop table t""##,
        ],
        &[
            r##"rg --no-ignore kept; for d in src; do cat $d/a.txt; done"##,
            r##"rg --no-ignore kept; set -e; cat src/a.txt"##,
            r##"rg --no-ignore kept; cat "$TMPDIR/a.txt""##,
            r##"rg --no-ignore kept; echo x > /dev/null"##,
            r##"rg --no-ignore kept; rm -f c\ d"##,
            r##"rg --no-ignore kept; rm -f -- -absent"##,
            r##"rg --no-ignore kept; echo x > out/new.txt"##,
            r##"rg --no-ignore kept; rg -u kept src"##,
            r##"rg --no-ignore kept; rg --unrestricted kept src"##,
            r##"rg --no-ignore kept; rg -n kept src"##,
            r##"rg --no-ignore kept; find src -fprint out/list.txt"##,
            r##"rg --no-ignore kept; sed -n 'w out/new.txt' notes.txt"##,
            r##"rg --no-ignore kept; sqlite3 app.db "select 1 from t""##,
        ],
    );
}

#[test]
fn names_fed_to_an_editor_keep_their_review() {
    check(
        "gaps-fed",
        &[
            r##"rg --no-ignore kept; rg -l --null 'a' . | xargs -0 sed -i 's/a/b/'"##,
            r##"rg --no-ignore kept; rg -l a . | xargs -n 1 mv -t out"##,
            r##"rg --no-ignore kept; fd -e txt -x sed -i 's/a/b/'"##,
        ],
        &[
            r##"rg --no-ignore kept; rg -l --null 'a' . | xargs -0 sed -n '1p'"##,
            r##"rg --no-ignore kept; rg -l a . | xargs -n 1 wc -l"##,
        ],
    );
}

#[test]
fn an_input_redirect_is_judged_as_a_pipe() {
    check(
        "gaps-input",
        &[
            r##"rg --no-ignore kept; xargs rm -rf < notes.txt"##,
            r##"rg --no-ignore kept; sh < notes.txt"##,
            r##"rg --no-ignore kept; python3 < notes.txt"##,
            r##"rg --no-ignore kept; wc -l < ~/.aws/credentials"##,
            r##"rg --no-ignore kept; wc -l < /etc/hosts"##,
        ],
        &[
            r##"rg --no-ignore kept; wc -l < notes.txt"##,
            r##"rg --no-ignore kept; xargs grep -C 1 kept < notes.txt"##,
        ],
    );
}

#[test]
fn work_set_aside_runs_and_work_thrown_away_does_not() {
    check(
        "gaps-aside",
        &[
            r##"rg --no-ignore kept; git stash drop"##,
            r##"rg --no-ignore kept; git stash clear"##,
            r##"rg --no-ignore kept; git stash pop"##,
            r##"rg --no-ignore kept; git stash branch topic"##,
            r##"rg --no-ignore kept; git stash store abc"##,
            r##"rg --no-ignore kept; git stash save later"##,
            r##"rg --no-ignore kept; git stash apply"##,
            r##"mv notes.txt out/kept.txt"##,
            r##"mv src ${PARENT}/x"##,
            r##"mv src ../x"##,
            r##"mv .git spare"##,
            r##"rg --no-ignore kept; mv notes.txt .hidden"##,
            r##"rg --no-ignore kept; mv notes.txt /dev/null"##,
            r##"rg --no-ignore kept; mv notes.txt "$TMPDIR/x""##,
            r##"rg --no-ignore kept; mv src spare && rm -rf spare"##,
            r##"rg --no-ignore kept; mv notes.txt spare && echo x > spare"##,
            r##"rg --no-ignore kept; mv notes.txt spare && mv out/kept.txt spare"##,
            r##"rg --no-ignore kept; mv src spare && sh -c 'rm -rf spare'"##,
            r##"rg --no-ignore kept; mv notes.txt spare && tar -xf a.tar -C absent"##,
        ],
        &[
            r##"rg --no-ignore kept; git stash"##,
            r##"rg --no-ignore kept; git stash -m drop"##,
            r##"rg --no-ignore kept; git stash push -m clear"##,
            r##"rg --no-ignore kept; mv -- src src.removed-ab12"##,
            r##"rg --no-ignore kept; mv notes.txt sub"##,
            r##"test ! -e spare && mv -- absent spare"##,
        ],
    );
}

/// The hooks Git runs may sit in an ordinary folder.
#[test]
fn moving_the_hooks_folder_keeps_its_review() {
    if !super::host() {
        return;
    }
    let ws = repository("gaps-hooks");
    std::fs::create_dir_all(ws.join("checks")).unwrap();
    std::fs::write(
        ws.join(".git/config"),
        "[core]\n\tbare = false\n\thooksPath = checks\n",
    )
    .unwrap();
    let on = super::guard_home("harm-on-hooks", &["omp"]);
    for command in [
        "rg --no-ignore kept; mv checks spare",
        "rg --no-ignore kept; mv ./checks spare",
    ] {
        let after = decide(command, &ws, &on);
        assert_eq!(after.minimum_action, "review", "{command}");
    }
}

/// A long configuration is parsed once, and its last line still counts.
#[test]
fn a_long_configuration_still_names_its_hooks_folder() {
    if !super::host() {
        return;
    }
    let ws = repository("gaps-long-config");
    std::fs::create_dir_all(ws.join("checks")).unwrap();
    let branches: String = (0..4000)
        .map(|n| {
            format!("[branch \"topic-{n}\"]\n\tremote = origin\n\tmerge = refs/heads/topic-{n}\n")
        })
        .collect();
    let on = super::guard_home("harm-on-long-config", &["omp"]);
    let set = |hooks: &str| {
        let text = format!("[core]\n\tbare = false\n{branches}{hooks}");
        std::fs::write(ws.join(".git/config"), text).unwrap();
    };
    set("");
    let command = "rg --no-ignore kept; mv checks spare";
    let without = decide(command, &ws, &on);
    assert_eq!(without.reason_code, CONTAINED, "{command}");
    set("[core]\n\thooksPath = checks\n");
    let with = decide(command, &ws, &on);
    assert_eq!(with.minimum_action, "review", "{command}");
}

#[test]
fn a_program_nobody_reads_from_a_pipe_keeps_its_review() {
    check(
        "gaps-stdin",
        &[
            r##"rg --no-ignore kept; cat notes.txt | bash -s"##,
            r##"rg --no-ignore kept; cat notes.txt | bash -eu"##,
            r##"rg --no-ignore kept; cat notes.txt | sh /dev/stdin"##,
            r##"rg --no-ignore kept; cat notes.txt | python3 -"##,
            r##"rg --no-ignore kept; cat notes.txt | python3 -W ignore"##,
            r##"rg --no-ignore kept; cat notes.txt | node -"##,
            r##"rg --no-ignore kept; cat notes.txt | perl"##,
            r##"rg --no-ignore kept; cat notes.txt | env A=1 bash"##,
            r##"rg --no-ignore kept; cat notes.txt | timeout 5 python3 -"##,
            r##"rg --no-ignore kept; cat notes.txt | make -f -"##,
            r##"rg --no-ignore kept; cat notes.txt | ed src/a.txt"##,
            r##"rg --no-ignore kept; bash <<< "ls""##,
        ],
        &[
            r##"rg --no-ignore kept; cat notes.txt | python3 -m json.tool"##,
            r##"rg --no-ignore kept; cat notes.txt | grep -c kept"##,
            r##"rg --no-ignore kept; python3 --version | head -1"##,
        ],
    );
}

/// Every function's constructor builds a new one from text.
#[test]
fn a_constructor_reached_from_a_value_keeps_its_review() {
    check(
        "gaps-constructor",
        &[
            r##"rg --no-ignore kept; node -e '[].constructor.constructor("return this")()'"##,
            r##"rg --no-ignore kept; node -e '[]["constructor"]["constructor"]("return this")()'"##,
        ],
        &[
            r##"rg --no-ignore kept; node -e 'class A { constructor() { this.x = 1 } } console.log(new A().x)'"##,
        ],
    );
}

/// Guard already hands these to the sandbox with entry off, so the switch
/// must not add a question to them.
#[test]
fn a_piped_program_boxed_with_entry_off_is_answered_the_same_with_entry_on() {
    if !super::host() {
        return;
    }
    let ws = repository("gaps-stdin-same");
    let off = super::guard_home("harm-off-stdin", &[]);
    let on = super::guard_home("harm-on-stdin", &["omp"]);
    for command in [
        "cat notes.txt | bash -s",
        "cat notes.txt | python3 -",
        "cat notes.txt | node -",
        "cat notes.txt | make -f -",
    ] {
        let before = decide(command, &ws, &off);
        let after = decide(command, &ws, &on);
        assert_eq!(after.minimum_action, before.minimum_action, "{command}");
        assert_eq!(after.reason_code, before.reason_code, "{command}");
    }
}

#[test]
fn names_handed_to_a_reader_run_and_to_a_writer_do_not() {
    check(
        "gaps-xargs",
        &[
            r##"rg --no-ignore kept; echo src | xargs rm -rf"##,
            r##"rg --no-ignore kept; xargs -a notes.txt rm"##,
            r##"rg --no-ignore kept; xargs -a ~/.aws/credentials cat"##,
            r##"rg --no-ignore kept; xargs wc -l /etc/hosts < notes.txt"##,
            r##"rg --no-ignore kept; echo ~/.aws/credentials | xargs cat"##,
            r##"rg --no-ignore kept; xargs sh < notes.txt"##,
        ],
        &[
            r##"rg --no-ignore kept; rg -l a . | xargs wc -l"##,
            r##"rg --no-ignore kept; rg -l a . | xargs -n 1 head -5"##,
            r##"rg --no-ignore kept; xargs -n 2 cat < notes.txt"##,
        ],
    );
}

/// A write through a link to a place that is not there. The answer must not
/// depend on the switch, and Guard must not let it out of the sandbox.
#[test]
fn a_write_through_a_dangling_link_is_answered_the_same_with_entry_on() {
    if !super::host() {
        return;
    }
    let ws = repository("gaps-dangling");
    let off = super::guard_home("harm-off-dangling", &[]);
    let on = super::guard_home("harm-on-dangling", &["omp"]);
    for command in [
        "echo x > out/dangling",
        "rg --no-ignore kept; echo x > out/dangling",
    ] {
        let before = decide(command, &ws, &off);
        let after = decide(command, &ws, &on);
        assert_ne!(before.minimum_action, "allow", "{command}");
        assert_eq!(
            (after.minimum_action, after.reason_code == CONTAINED),
            (before.minimum_action, before.reason_code == CONTAINED),
            "{command}"
        );
    }
}

/// A file a program is told to write is judged where it lands, also when its
/// name sits inside an option or a script.
#[test]
fn an_output_outside_the_workspace_keeps_its_review() {
    check(
        "gaps-outputs",
        &[
            r##"rg --no-ignore kept | sed -n 'w /usr/share/kept.txt'"##,
            r##"rg --no-ignore kept | sed -n 's/a/b/w /usr/share/kept.txt'"##,
            r##"rg --no-ignore kept | sed -n 's|a|b|w /usr/share/kept.txt'"##,
            r##"rg --no-ignore kept | sed -n 'w ../kept.txt'"##,
            r##"rg --no-ignore kept | sed -n 'w sub/shared/kept.txt'"##,
            r##"rg --no-ignore kept | sort -o/usr/share/kept.txt"##,
            r##"rg --no-ignore kept | sort -o /usr/share/kept.txt"##,
            r##"rg --no-ignore kept | sort -o ../kept.txt"##,
            r##"rg --no-ignore kept | tee /usr/share/kept.txt"##,
            r##"rg --no-ignore kept | dd of=/usr/share/kept.txt"##,
            r##"rg --no-ignore kept | awk '{print > "/usr/share/kept.txt"}'"##,
            r##"rg --no-ignore kept; tar -cf /usr/share/kept.tar src"##,
            r##"rg --no-ignore kept; find src -fprint /usr/share/kept.txt"##,
            r##"rg --no-ignore kept; export OLDPWD=/etc && cd sub && cd - && cat passwd"##,
        ],
        &[
            r##"rg --no-ignore kept | sed -n 'w out/new.txt'"##,
            r##"rg --no-ignore kept | sort -o out/new.txt"##,
            r##"rg --no-ignore kept | sort -oout/new.txt"##,
            r##"rg --no-ignore kept | tee out/new.txt"##,
            r##"rg --no-ignore kept | awk '{print > "out/new.txt"}'"##,
            r##"rg --no-ignore kept; tar -cf out/new.tar src"##,
            r##"rg --no-ignore kept; find src -fprint out/new.txt"##,
        ],
    );
}

/// Scripts behind a launcher that only the reader of literal scripts takes to
/// a review: the sandbox does not take the place of that review.
#[test]
fn a_launched_script_reviewed_by_its_text_is_not_boxed() {
    use crate::native_command_controls::{REVIEWED_AS_SCRIPTS, REVIEWED_IN_ORDER};
    if !host() {
        return;
    }
    let ws = repository("launched-scripts");
    std::fs::create_dir_all(ws.join("build")).unwrap();
    for file in ["build/kept.txt", "a", "b", "n"] {
        std::fs::write(ws.join(file), "kept\n").unwrap();
    }
    let harnesses = ["claude-code", "codex", "omp"];
    let on = guard_home("harm-on-launched-scripts", &harnesses);
    let mut commands = vec![REVIEWED_IN_ORDER.to_owned()];
    for step in REVIEWED_AS_SCRIPTS {
        commands.push(format!("timeout 5 bash -c 'echo ok'; {step}"));
        commands.push(format!("{step}\ntimeout 5 bash -c 'echo ok'"));
    }
    let mut wrong = Vec::new();
    for command in &commands {
        for harness in harnesses {
            let after = decide_for(harness, command, &ws, &on);
            if after.minimum_action != "review" || after.reason_code == CONTAINED {
                wrong.push(format!(
                    "{harness} {command}: {} {}",
                    after.minimum_action, after.reason_code
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A project file handed to a fed program is judged as one handed to a script:
/// where it leads, and what the code does with it.
#[test]
fn a_file_handed_to_a_fed_program_is_judged_with_the_code() {
    const SHOWS: &str = "import sys\nprint(open(sys.argv[1]).read())\nPY";
    let fed = |operands: &str, code: &str| format!("python3 - {operands} <<'PY'\n{code}");
    let held = [
        fed(
            "out/kept.txt",
            "import sys\nopen(sys.argv[1], 'w').write('')\nPY",
        ),
        fed("out/kept.txt", "import os, sys\nos.remove(sys.argv[1])\nPY"),
        fed(
            "notes.txt",
            "import sys\nexec(open(sys.argv[1]).read())\nPY",
        ),
        fed("sub/shared/x.txt", SHOWS),
        fed("../../x.txt", SHOWS),
        fed("/etc/hosts", SHOWS),
        fed(".env", SHOWS),
    ];
    let quiet = [
        fed("notes.txt", SHOWS),
        fed("notes.txt --limit=5", SHOWS),
        format!("python3 - <<'PY' notes.txt | tail -5\n{SHOWS}"),
    ];
    check(
        "gaps-fed-operand",
        &held.each_ref().map(String::as_str),
        &quiet.each_ref().map(String::as_str),
    );
}
