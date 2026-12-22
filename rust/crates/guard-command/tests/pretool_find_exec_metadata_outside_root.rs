#![cfg(unix)]

//! `find` over a sibling repository with a metadata child.
//!
//! An agent working in one repository often checks file times or sizes in a
//! sibling checkout, as `find ~/Code/org/service-api/src -type f -exec stat
//! -f "%m %N" {} \;` does. `find` over the same root with no child was
//! already allowed, and so was the same `-exec stat` after `cd` into the
//! sibling, but naming the sibling from the current repository went to review
//! because the fan-out proof only accepted roots inside the working
//! directory. `ls` and `stat` print only what a listing shows about each
//! file, so they may now walk a root outside the working directory when that
//! root is a non-hidden directory below home that a plain read accepts.
//! Children that read file contents stay bound to the working directory.

use serde_json::json;

use crate::git_helper_fixture as fixture;
use crate::pretool_home_layout_reads::{layout, write};

#[test]
fn a_metadata_child_may_walk_a_sibling_repository() {
    let layout = layout("find-exec-metadata-sibling");
    let home = &layout.home;
    let sibling = layout.org.join("service-api");
    let cwd = layout.org.join("app-portal");
    write(home.join(".toolcfg/settings.json"), "{}\n");
    std::os::unix::fs::symlink(home.join(".toolcfg"), layout.org.join("linked")).unwrap();
    let sib = fixture::shell_word(&sibling);
    let org = fixture::shell_word(&layout.org);
    let home_word = fixture::shell_word(home);
    let cases = [
        (
            format!(r#"find {sib}/src -type f -exec stat -f "%m %N" {{}} \;"#),
            true,
        ),
        (format!("find {sib}/src -type f -exec ls -l {{}} +"), true),
        (
            r"find ~/Code/org/service-api/src -type f -exec stat {} \;".to_owned(),
            true,
        ),
        (
            "find ../service-api -type f -exec ls -la {} +".to_owned(),
            true,
        ),
        (
            "find ../service-api -type f -print0 | xargs -0 stat".to_owned(),
            true,
        ),
        // Children that read contents stay bound to the working directory.
        (format!("find {sib}/src -type f -exec cat {{}} +"), false),
        (
            format!("find {sib}/src -type f -name '*.rs' -exec cat {{}} +"),
            false,
        ),
        (format!("find {sib}/src -type f -exec wc -l {{}} +"), false),
        // Home itself, a home dot-directory, a link into one and a root
        // outside home keep review whatever the child.
        (r"find ~ -type f -exec stat {} \;".to_owned(), false),
        (
            format!("find {home_word} -type f -exec ls -l {{}} +"),
            false,
        ),
        (
            r"find ~/.toolcfg -type f -exec stat {} \;".to_owned(),
            false,
        ),
        (
            format!(r"find {org}/linked -type f -exec stat {{}} \;"),
            false,
        ),
        (r"find /etc -type f -exec stat {} \;".to_owned(), false),
        // A quoted or escaped `~` never reaches the shell as the home
        // directory. The word stays the literal relative name `~/Code/...`,
        // which `find` looks for under the working directory, so the home
        // path this proof would resolve is not the path the command walks.
        (
            r"find '~/Code/org/service-api/src' -type f -exec stat {} \;".to_owned(),
            false,
        ),
        (
            r#"find "~/Code/org/service-api/src" -type f -exec ls -l {} +"#.to_owned(),
            false,
        ),
        (
            r"find \~/Code/org/service-api/src -type f -exec stat {} \;".to_owned(),
            false,
        ),
    ];
    for harness in ["zcode", "codex", "claude-code"] {
        for (command, allowed) in &cases {
            let result = fixture::evaluate_pre_tool_envelope_with_context(
                harness,
                "PreToolUse",
                &json!({"tool_name":"Bash", "tool_input":{"command":command}}),
                None,
                None,
                home.to_str(),
                cwd.to_str(),
            );
            assert_eq!(
                result.decision == "allow",
                *allowed,
                "{harness}: {command} => {} / {}",
                result.decision,
                result.reason_code
            );
        }
    }
}

/// `find ~/Downloads/widgets-1.4.0 -type f -exec basename {} \;` prints the
/// last component of each name the walk already lists. `basename` opens no
/// file, so it walks the same roots outside the working directory that `ls`
/// and `stat` may, and `$HOME` spells the root the way `~` does.
#[test]
fn a_basename_child_may_walk_a_folder_below_home() {
    let layout = layout("find-exec-basename-downloads");
    let home = &layout.home;
    let cwd = layout.org.join("app-portal");
    write(
        home.join("Downloads/widgets-1.4.0/widgets-1.4.0.js"),
        "export {};\n",
    );
    write(home.join(".toolcfg/settings.json"), "{}\n");
    let cases = [
        (
            r"find ~/Downloads/widgets-1.4.0 -maxdepth 1 -type f -exec basename {} \; | sort",
            true,
        ),
        (
            r#"find "$HOME/Downloads/widgets-1.4.0" -type f -exec basename {} \; | sort"#,
            true,
        ),
        (
            r#"find "${HOME}/Downloads/widgets-1.4.0" -type f -exec basename {} +"#,
            true,
        ),
        (
            r#"git status --short && find "$HOME/Downloads/widgets-1.4.0" -type f -exec basename {} \;"#,
            true,
        ),
        (r#"find "$HOME/Downloads" -type f -exec stat {} \;"#, true),
        // Home itself, a home dot-directory, a root outside home, and a
        // walk that is not bound to regular files keep review.
        (r#"find "$HOME" -type f -exec basename {} \;"#, false),
        (r"find ~/.toolcfg -type f -exec basename {} \;", false),
        (r"find /etc -type f -exec basename {} \;", false),
        (
            r"find ~/Downloads/widgets-1.4.0 -exec basename {} \;",
            false,
        ),
        (
            r"find ~/Downloads/widgets-1.4.0 -type f -exec basename {} \; -delete",
            false,
        ),
        // A child named by path is not the `basename` this proof knows.
        (
            r"find ~/Downloads/widgets-1.4.0 -type f -exec ./basename {} \;",
            false,
        ),
        // A literal `$HOME` names a folder below the working directory, and
        // another variable is not home at all.
        (
            r"find '$HOME/Downloads/widgets-1.4.0' -type f -exec basename {} \;",
            false,
        ),
        (
            r"find \$HOME/Downloads/widgets-1.4.0 -type f -exec basename {} \;",
            false,
        ),
        (
            r#"find "$HOMEDIR/Downloads" -type f -exec basename {} \;"#,
            false,
        ),
        // A child that reads contents stays bound to the working directory.
        (
            r#"find "$HOME/Downloads/widgets-1.4.0" -type f -exec cat {} \;"#,
            false,
        ),
    ];
    for harness in ["codex", "claude-code", "omp"] {
        for (command, allowed) in cases {
            let result = fixture::evaluate_pre_tool_envelope_with_context(
                harness,
                "PreToolUse",
                &json!({"tool_name":"Bash", "tool_input":{"command":command}}),
                None,
                None,
                home.to_str(),
                cwd.to_str(),
            );
            assert_eq!(
                result.decision == "allow",
                allowed,
                "{harness}: {command} => {} / {}",
                result.decision,
                result.reason_code
            );
        }
    }
}

/// `find ~/Code/org/service-api -maxdepth 3 -name '*.md' -exec ls -la {} +`
/// lists the notes in a sibling checkout without `-type f`, so the walk also
/// hands `ls` directories and links. `ls -l`, `ls -d` and `stat` describe a
/// link where it is, so they take every entry the walk lists, as does find's
/// own `-ls`. A child that follows a link named on its command line (plain
/// `ls`, `-L`, `-H`) keeps the `-type f` bound: `linked.md` points into a
/// home dot-directory.
#[test]
fn a_child_that_keeps_links_in_place_needs_no_regular_file_bound() {
    let layout = layout("find-exec-metadata-any-type");
    let home = &layout.home;
    let sibling = layout.org.join("service-api");
    let cwd = layout.org.join("app-portal");
    write(sibling.join("docs/guide.md"), "# Guide\n");
    write(sibling.join("notes.md/today.txt"), "notes\n");
    write(home.join(".toolcfg/settings.json"), "{}\n");
    std::os::unix::fs::symlink(home.join(".toolcfg"), sibling.join("linked.md")).unwrap();
    let sib = fixture::shell_word(&sibling);
    let cases = [
        (
            format!(
                "find {sib} -maxdepth 3 -name '*.md' -exec ls -la {{}} + 2>/dev/null | head -40"
            ),
            true,
        ),
        (
            r"find ~/Code/org/service-api -name '*.md' -exec ls -l {} \;".to_owned(),
            true,
        ),
        (
            "find ../service-api -name '*.md' -exec ls -ld {} +".to_owned(),
            true,
        ),
        (format!("find {sib} -name '*.md' -exec stat {{}} +"), true),
        (format!("find {sib} -type d -exec ls -la {{}} +"), true),
        (format!("find {sib} -maxdepth 2 -name '*.md' -ls"), true),
        (
            "find ../service-api -type f -ls 2>&1 | head".to_owned(),
            true,
        ),
        (
            "find . -maxdepth 3 -name '*.md' -exec ls -la {} +".to_owned(),
            true,
        ),
        // These follow `linked.md` into the home dot-directory.
        (format!("find {sib} -name '*.md' -exec ls {{}} +"), false),
        (format!("find {sib} -name '*.md' -exec ls -a {{}} +"), false),
        (
            format!("find {sib} -name '*.md' -exec ls -lL {{}} +"),
            false,
        ),
        (
            format!("find {sib} -name '*.md' -exec ls -l -C {{}} +"),
            false,
        ),
        (
            format!("find {sib} -name '*.md' -exec ls -l1 {{}} +"),
            false,
        ),
        (
            format!("find {sib} -name '*.md' -exec ls -lf {{}} +"),
            false,
        ),
        (format!("find {sib} -name '*.md' -exec ls -dC {{}} +"), true),
        (
            format!("find {sib} -name '*.md' -exec ls -l -H {{}} +"),
            false,
        ),
        (
            format!("find {sib} -name '*.md' -exec ls -l --dereference {{}} +"),
            false,
        ),
        (
            format!("find {sib} -name '*.md' -exec stat -L {{}} +"),
            false,
        ),
        (
            format!("find {sib} -name '*.md' -exec stat --dereference {{}} +"),
            false,
        ),
        // A value-taking option can swallow the `-d` or `-l` beside it.
        (
            format!("find {sib} -name '*.md' -exec ls -I -d {{}} +"),
            false,
        ),
        (
            format!("find {sib} -name '*.md' -exec ls -I -l {{}} +"),
            false,
        ),
        (
            format!("find {sib} -name '*.md' -exec ls -w -l {{}} +"),
            false,
        ),
        (
            format!("find {sib} -name '*.md' -exec ls -T -d {{}} +"),
            false,
        ),
        (
            format!("find {sib} -name '*.md' -exec ls -D -l {{}} +"),
            false,
        ),
        // GNU `stat -f` reports the file system a link points into.
        (
            format!("find {sib} -name '*.md' -exec stat -f {{}} +"),
            false,
        ),
        (
            format!("find {sib} -name '*.md' -exec stat -fc %n {{}} +"),
            false,
        ),
        (format!("find -L {sib} -name '*.md' -ls"), false),
        (format!("find {sib} -follow -name '*.md' -ls"), false),
        // A reader still needs `-type f` and the working directory.
        (format!("find {sib} -name '*.md' -exec cat {{}} +"), false),
        (format!("find {sib} -name '*.md' -exec wc -l {{}} +"), false),
        // `-ls` takes the metadata roots and nothing after it.
        (r"find ~/.toolcfg -name '*.json' -ls".to_owned(), false),
        (r"find ~ -maxdepth 1 -ls".to_owned(), false),
        (r"find /etc -name '*.conf' -ls".to_owned(), false),
        (format!("find {sib} -name '*.md' -ls -delete"), false),
        (format!("find {sib} -name '*.md' -print -ls"), false),
    ];
    for harness in ["qoder", "zcode", "codex", "claude-code"] {
        for (command, allowed) in &cases {
            let result = fixture::evaluate_pre_tool_envelope_with_context(
                harness,
                "PreToolUse",
                &json!({"tool_name":"Bash", "tool_input":{"command":command}}),
                None,
                None,
                home.to_str(),
                cwd.to_str(),
            );
            assert_eq!(
                result.decision == "allow",
                *allowed,
                "{harness}: {command} => {} / {}",
                result.decision,
                result.reason_code
            );
        }
    }
}
