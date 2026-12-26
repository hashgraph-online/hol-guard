use super::expand;
use std::path::{Path, PathBuf};

fn tree(label: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/for-loop-find-words")
        .join(format!("{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for file in ["src/main.js", "src/lib/util.js", "src/notes.md"] {
        let path = root.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "x\n").unwrap();
    }
    crate::runtime_read_paths::canonicalize_text(&root).unwrap()
}

#[test]
fn a_find_list_is_written_out_as_its_plain_paths() {
    let root = tree("plain");
    let cwd = root.to_str();
    assert_eq!(
        expand("for f in $(find src -type f); do cat \"$f\"; done", cwd).as_deref(),
        Some("for f in src/lib/util.js src/main.js src/notes.md; do cat \"$f\"; done")
    );
    assert_eq!(
        expand(
            "ls; for f in $(find src -name '*.js' -type f -maxdepth 1); do wc -l \"$f\"; done",
            cwd
        )
        .as_deref(),
        Some("ls; for f in src/main.js; do wc -l \"$f\"; done")
    );
    assert!(expand(
        "cat README.md 2>/dev/null && echo --- | head -1; for f in $(find src -type f); do cat \"$f\"; done",
        cwd
    )
    .is_some());
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn any_path_or_shape_the_list_cannot_be_written_as_stays_opaque() {
    let root = tree("opaque");
    let cwd = root.to_str();
    for command in [
        // Not a loop list, or not the whole list.
        "echo $(find src -type f)",
        "for f in $(find src -type f) README.md; do cat \"$f\"; done",
        "echo \"for f in $(find src -type f); do\"",
        // A `find` this pass does not read.
        "for f in $(find src); do cat \"$f\"; done",
        "for f in $(find src -type f -exec rm {} +); do :; done",
        "for f in $(find src -type f -newer x); do cat \"$f\"; done",
        "for f in $(find -L src -type f); do cat \"$f\"; done",
        "for f in $(find src -type f -name *.js); do cat \"$f\"; done",
        "for f in $(find missing -type f); do cat \"$f\"; done",
        // A changed field separator splits the paths differently.
        "IFS=/; for f in $(find src -type f); do cat \"$f\"; done",
        // A directory change before the loop, or one a pass runs before the
        // next listing, points `find` at a tree this walk did not read.
        "cd /elsewhere && for f in $(find src -type f); do cat \"$f\"; done",
        "pushd /elsewhere; for f in $(find src -type f); do cat \"$f\"; done",
        "(cd /elsewhere; for f in $(find src -type f); do cat \"$f\"; done)",
        "for d in a b; do for f in $(find src -type f); do cat \"$f\"; done; cd ..; done",
        "source ./env.sh; for f in $(find src -type f); do cat \"$f\"; done",
        ". ./env.sh; for f in $(find src -type f); do cat \"$f\"; done",
        // A name the shell would not take, read without slicing inside it.
        "for \u{e9} in $(find src -type f); do echo ok; done",
        // A quoted or escaped directory word is the same word to the shell.
        "\"c\"d /elsewhere; for f in $(find src -type f); do cat \"$f\"; done",
        "c\\d /elsewhere; for f in $(find src -type f); do cat \"$f\"; done",
        // A step before the loop that can change the tree it lists.
        "git checkout other; for f in $(find src -type f); do cat \"$f\"; done",
        "echo x > src/.env; for f in $(find src -type f); do cat \"$f\"; done",
        "cp ../a/.env src/; for f in $(find src -type f); do cat \"$f\"; done",
        "find src -delete; for f in $(find src -type f); do cat \"$f\"; done",
        "echo $(touch src/.env); for f in $(find src -type f); do cat \"$f\"; done",
        "sleep 1 & for f in $(find src -type f); do cat \"$f\"; done",
        "while true; do for f in $(find src -type f); do cat \"$f\"; done; done",
        "for f in $(find src -type f); do :; done; for g in $(find src -type f); do :; done",
        "eval \"$X\"; for f in $(find src -type f); do cat \"$f\"; done",
    ] {
        assert_eq!(expand(command, cwd), None, "{command}");
    }
    // A path the shell would split or match as a pattern.
    for name in ["src/a b.js", "src/x*.js", "src/x[1].js", "src/a$b.js"] {
        // Windows cannot hold a file whose name has a `*`.
        if cfg!(windows) && name.contains('*') {
            continue;
        }
        std::fs::write(root.join(name), "x\n").unwrap();
        assert_eq!(
            expand("for f in $(find src -type f); do cat \"$f\"; done", cwd),
            None,
            "{name}"
        );
        std::fs::remove_file(root.join(name)).unwrap();
    }
    // A name past ASCII, which `find` and this matcher count differently.
    std::fs::write(root.join("src/.env.\u{e9}"), "x\n").unwrap();
    for list in ["find src -type f -name '??????'", "find src -type f"] {
        let command = format!("for f in $({list}); do cat \"$f\"; done");
        assert_eq!(expand(&command, cwd), None, "{command}");
    }
    std::fs::remove_file(root.join("src/.env.\u{e9}")).unwrap();
    // More paths than the unroller writes out.
    for index in 0..40 {
        std::fs::write(root.join(format!("src/f{index}.txt")), "x\n").unwrap();
    }
    assert_eq!(
        expand("for f in $(find src -type f); do cat \"$f\"; done", cwd),
        None
    );
    let _ = std::fs::remove_dir_all(root);
}

#[cfg(unix)]
#[test]
fn a_linked_start_or_entry_is_not_followed() {
    let root = tree("linked");
    let cwd = root.to_str();
    std::os::unix::fs::symlink(root.join("src"), root.join("alias")).unwrap();
    assert_eq!(
        expand("for f in $(find alias -type f); do cat \"$f\"; done", cwd),
        None
    );
    std::os::unix::fs::symlink("/etc/hosts", root.join("src/hosts")).unwrap();
    assert_eq!(
        expand("for f in $(find src -type f); do cat \"$f\"; done", cwd).as_deref(),
        Some("for f in src/lib/util.js src/main.js src/notes.md; do cat \"$f\"; done")
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn find_from_dot_still_reads_and_star_heavy_names_match_quickly() {
    let root = tree("dot");
    let cwd = root.to_str();
    assert!(expand(
        "for f in $(find . -name '*.md' -type f); do cat \"$f\"; done",
        cwd
    )
    .is_some());
    let pattern = format!("{}z", "*".repeat(64));
    let name = "a".repeat(200);
    assert!(!super::matches(pattern.as_bytes(), name.as_bytes()));
    assert!(super::matches(b"*.js", b"main.js"));
    assert!(super::matches(b"m?in*", b"main.js"));
    assert!(!super::matches(b"*.js", b"main.ts"));
    assert!(super::matches(b"**a*", b"xxa"));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_grep_filtered_find_list_keeps_only_the_files_holding_the_word() {
    let root = tree("grep");
    let cwd = root.to_str();
    std::fs::write(root.join("src/main.js"), "function _reset() {}\n").unwrap();
    std::fs::write(root.join("src/notes.md"), "call _reset first\n").unwrap();
    let loop_over = |list: &str| {
        format!("for file in $({list}); do\n  sed -i 's/_reset/_reset_impl/g' \"$file\"\ndone\n")
    };
    // `grep` reads every candidate, so that read is judged before the loop.
    let written = format!(
        "grep -lF _reset src/lib/util.js src/main.js src/notes.md >/dev/null; {}",
        loop_over("src/main.js src/notes.md")
            .replace("$(", "")
            .replace(')', "")
    );
    for list in [
        r#"find src -type f \( -name "*.js" -o -name "*.md" \) -exec grep -l "_reset" {} \;"#,
        r"find src -type f \( -name '*.js' -o -name '*.md' \) -exec grep -lF _reset {} +",
        r"find src -type f -exec grep -l -F _reset {} \;",
    ] {
        assert_eq!(
            expand(&loop_over(list), cwd).as_deref(),
            Some(written.as_str()),
            "{list}"
        );
    }
    assert_eq!(
        expand(r"for f in $(find src -type f -name '*.js' -exec grep -l _reset {} \;); do cat $f; done", cwd).as_deref(),
        Some("grep -lF _reset src/lib/util.js src/main.js >/dev/null; for f in src/main.js; do cat $f; done")
    );
    // No file holds the word, so the loop has no list to write out.
    assert_eq!(
        expand(
            r"for f in $(find src -type f -exec grep -l absent_word {} \;); do cat $f; done",
            cwd
        ),
        None
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_find_filter_this_pass_cannot_read_ahead_keeps_the_list_opaque() {
    let root = tree("grep-opaque");
    let cwd = root.to_str();
    std::fs::write(root.join("src/main.js"), "_reset\n").unwrap();
    for list in [
        // A pattern grep reads as a regular expression, or other grep options.
        r"find src -type f -exec grep -l '_re.et' {} \;",
        r"find src -type f -exec grep -lv _reset {} \;",
        r"find src -type f -exec grep -li _reset {} \;",
        r"find src -type f -exec grep -r -l _reset {} \;",
        r"find src -type f -exec grep _reset {} \;",
        r"find src -type f -exec grep -l -e _reset {} \;",
        // Another program, or more tests after the `-exec`.
        r"find src -type f -exec sh -c 'grep -l _reset $1' _ {} \;",
        r"find src -type f -exec grep -l _reset {} \; -print",
        r"find src -type f -exec grep -l _reset {} \; -delete",
        r"find src -type f -exec grep -l _reset {} ; -o -name x",
        // A group that is not just `-name` tests joined by `-o`.
        r"find src -type f \( -name '*.js' -a -name '*.md' \)",
        r"find src -type f \( -name '*.js' -o -path '*.md' \)",
        r"find src -type f \( -name '*.js' -o -name '*.md'",
        r"find src -type f -name '*.js' \( -name '*.md' \)",
        r"find src -type f -name '*.js' -o -name '*.md'",
        // A nested substitution in the `find` words.
        r"find src -type f -name $(echo x)",
        r#"find src -type f -name "$(id)""#,
    ] {
        let command = format!("for f in $({list}); do cat \"$f\"; done");
        assert_eq!(expand(&command, cwd), None, "{list}");
    }
    // A file too large to read whole ends the snapshot rather than dropping out.
    std::fs::write(root.join("src/big.js"), vec![b'x'; (1 << 20) + 1]).unwrap();
    assert_eq!(
        expand(
            r"for f in $(find src -type f -exec grep -l _reset {} \;); do cat $f; done",
            cwd
        ),
        None
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn the_substitution_ends_at_its_own_closing_parenthesis() {
    use super::filters::substitution_end;
    assert_eq!(substitution_end(r"$(find . \( -name a \))"), Some(22));
    assert_eq!(substitution_end("$(find . -name ')')"), Some(18));
    assert_eq!(substitution_end("$(find . -name \")\")"), Some(18));
    assert_eq!(substitution_end("$(find $(pwd))"), None);
    assert_eq!(substitution_end("$(find `pwd`)"), None);
    assert_eq!(substitution_end("$(find \"$(pwd)\")"), None);
    assert_eq!(substitution_end("$(find ."), None);
}

#[test]
fn a_non_ascii_name_no_pattern_can_match_is_left_out() {
    let root = tree("non-ascii");
    let cwd = root.to_str();
    std::fs::write(root.join("src/caf\u{e9}.js"), "x\n").unwrap();
    assert_eq!(
        expand(
            r"for f in $(find src -type f -name 'main.*'); do cat $f; done",
            cwd
        )
        .as_deref(),
        Some("for f in src/main.js; do cat $f; done")
    );
    // A pattern that could match it, `?`, or no pattern keeps the list opaque.
    for list in [
        "find src -type f -name '*.js'",
        "find src -type f -name 'caf?.js'",
        "find src -type f",
    ] {
        let command = format!("for f in $({list}); do cat $f; done");
        assert_eq!(expand(&command, cwd), None, "{list}");
    }
    let _ = std::fs::remove_dir_all(root);
}

#[cfg(unix)]
#[test]
fn a_leading_cd_into_the_working_directory_is_read_through() {
    let root = tree("cd-prefix");
    let cwd = root.to_str();
    let dir = root.to_str().unwrap();
    // Only a plain path is read through, so a checkout under a path with a
    // blank or other shell character cannot show the positive case.
    let plain = dir
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b));
    if plain {
        assert_eq!(
            expand(
                &format!("cd {dir} && for f in $(find src -type f); do cat \"$f\"; done"),
                cwd
            )
            .as_deref(),
            Some("for f in src/lib/util.js src/main.js src/notes.md; do cat \"$f\"; done")
        );
    }
    // Any other directory, a quoted or relative target, a `.` or `..` step
    // (the shell drops `link/..` by text, without following the link), or a
    // later `cd` keeps the list opaque.
    let linked = root.join("src/link");
    std::os::unix::fs::symlink(root.join("src/lib"), &linked).unwrap();
    let linked = linked.to_str().unwrap();
    for command in [
        format!("cd {linked}/../.. && for f in $(find src -type f); do cat \"$f\"; done"),
        format!("cd {dir}/src/.. && for f in $(find src -type f); do cat \"$f\"; done"),
        format!("cd {dir}/. && for f in $(find src -type f); do cat \"$f\"; done"),
        format!("cd {dir}/src && for f in $(find lib -type f); do cat \"$f\"; done"),
        format!("cd '{dir}' && for f in $(find src -type f); do cat \"$f\"; done"),
        "cd src && for f in $(find lib -type f); do cat \"$f\"; done".to_owned(),
        format!("cd {dir}; for f in $(find src -type f); do cat \"$f\"; done"),
        format!("cd {dir} && cd src && for f in $(find lib -type f); do cat \"$f\"; done"),
    ] {
        assert_eq!(expand(&command, cwd), None, "{command}");
    }
}
