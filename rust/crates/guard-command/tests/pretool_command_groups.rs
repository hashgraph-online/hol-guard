#![cfg(unix)]

use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use serde_json::json;

fn evaluate(harness: &str, command: &str, root: &std::path::Path) -> String {
    evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &json!({"tool_name":"bash", "tool_input":{"command":command}}),
        None,
        None,
        root.to_str(),
        root.to_str(),
    )
    .minimum_action
}

/// A whole command the shell runs as one group owns exactly what the list
/// inside it owns. `(cd src && npm test)` is how an agent runs a build without
/// moving the shell it came from, and `{ … ; }` is the same list without the
/// child; both reached the compound-shell refusal and asked, whatever the list
/// was. The list now decides, so a group around proven reads is proven and a
/// group around a write or a secret is not.
#[test]
fn a_whole_command_group_is_read_as_the_list_inside_it() {
    let nonce = crate::unique_nanos::unique_nanos();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/command-group-fixtures")
        .join(format!("fixture-{}-{nonce}", std::process::id()));
    std::fs::create_dir_all(root.join("project")).unwrap();
    let root = std::fs::canonicalize(root).unwrap();
    let project = root.join("project");
    std::fs::write(project.join("one.txt"), "ordinary fixture\n").unwrap();
    std::fs::write(project.join(".env"), "SYNTHETIC_ONLY=fixture\n").unwrap();
    let inside = project.display().to_string();

    for harness in ["omp", "zcode", "claude-code", "codex", "cursor"] {
        for (command, allowed) in [
            // The list inside the group is the one the plain spelling proves.
            (format!("(cd {inside} && cat one.txt)"), true),
            (format!("( cd {inside} && cat one.txt )"), true),
            (format!("(cat {inside}/one.txt)"), true),
            (format!("{{ cd {inside} && cat one.txt; }}"), true),
            (format!("{{ cat {inside}/one.txt; }}"), true),
            // A group's directory change does not outlive it, so reading the
            // list as though it did can only widen what the command owns.
            (format!("(cd {inside}; cat one.txt; cat one.txt)"), true),
            // What the list is refused for, the group is refused for.
            (format!("(cd {inside} && cat .env)"), false),
            (format!("(cd {inside} && rm one.txt)"), false),
            (format!("{{ cd {inside} && cat .env; }}"), false),
            (format!("(cd {inside} && cat $(echo one.txt))"), false),
            // Text outside the brackets is text the list does not account
            // for. A group that is only one item of a longer list is left to
            // the path that already reads such a list, not stripped here.
            (format!("(cd {inside} && cat one.txt) > out.txt"), false),
            (format!("(cd {inside} && cat one.txt) &"), false),
            // A pipe into a text filter only shortens what the list prints,
            // so the list still decides.
            (format!("(cd {inside} && cat one.txt) | cat"), true),
            (format!("(cd {inside} && cat .env) | cat"), false),
            (format!("(cd {inside} && rm one.txt) | cat"), false),
            (format!("(cd {inside} && cat one.txt) | sh"), false),
            // A second bracket of either kind is a nesting or an expansion
            // this pass has not read.
            (format!("((cd {inside} && cat one.txt))"), false),
            (format!("(cd {inside} && cat \"${{HOME}}/one.txt\")"), false),
            // A newline ends a list the way `;` does, so a brace group
            // written over two lines is the group its one-line spelling is.
            (format!("{{ cd {inside} && cat one.txt\n}}"), true),
            (format!("{{ cat {inside}/one.txt\n  }}"), true),
            (format!("{{ cd {inside} && cat .env\n}}"), false),
            // `{` is a word unless whitespace separates it from the list, and
            // the list has to be terminated for `}` to be a bracket.
            (format!("{{cd {inside} && cat one.txt; }}"), false),
            (format!("{{ cd {inside} && cat one.txt }}"), false),
        ] {
            assert_eq!(
                evaluate(harness, &command, &root) == "allow",
                allowed,
                "{harness}: {command}"
            );
        }
    }
    std::fs::remove_dir_all(root).unwrap();
}

/// A list whose elements are subshell groups: the monorepo spelling
/// `(cd api && npm test) && (cd web && npm test)`. Each group runs its list in
/// a child shell, so the list is what the group can run. Only the whole
/// command being one group was read that way, so a second element left the
/// command at the compound-shell refusal and asked, whatever the lists were.
#[test]
fn a_list_of_command_groups_is_read_as_the_lists_inside_them() {
    let nonce = crate::unique_nanos::unique_nanos();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/command-group-fixtures")
        .join(format!("list-{}-{nonce}", std::process::id()));
    std::fs::create_dir_all(root.join("api")).unwrap();
    std::fs::create_dir_all(root.join("web")).unwrap();
    let root = std::fs::canonicalize(root).unwrap();
    let api = root.join("api");
    let web = root.join("web");
    std::fs::write(api.join("one.txt"), "ordinary fixture\n").unwrap();
    std::fs::write(api.join(".env"), "SYNTHETIC_ONLY=fixture\n").unwrap();
    std::fs::write(web.join("two.txt"), "ordinary fixture\n").unwrap();
    let api = api.display().to_string();
    let web = web.display().to_string();

    for harness in ["omp", "zcode", "claude-code", "codex", "cursor"] {
        for (command, allowed) in [
            // Every element is the list its brackets hold.
            (
                format!("(cd {api} && cat one.txt) && (cd {web} && cat two.txt)"),
                true,
            ),
            (
                format!("(cd {api} && cat one.txt); (cd {web} && cat two.txt)"),
                true,
            ),
            (
                format!("(cd {api} && cat one.txt) || cat {web}/two.txt"),
                true,
            ),
            (
                format!("(cd {api} && cat one.txt) && cat {web}/two.txt"),
                true,
            ),
            (
                format!("cat {web}/two.txt && (cd {api} && cat one.txt)"),
                true,
            ),
            // What one list is refused for, the command is refused for.
            (
                format!("(cd {api} && cat .env) && cat {web}/two.txt"),
                false,
            ),
            (
                format!("(cd {api} && cat one.txt) && (cd {api} && cat .env)"),
                false,
            ),
            (
                format!("(cd {api} && cat one.txt) && (cd {api} && rm one.txt)"),
                false,
            ),
            // A group piped into a text filter is the list with shorter
            // output. Any other single `|` or `&` keeps the child shell the
            // brackets carry, so the list inside would pipe or background
            // its last command alone. Those spellings stay where they were.
            (format!("(cd {api} && cat one.txt) | cat"), true),
            (format!("(cd {api} && cat .env) | cat"), false),
            (
                format!("cat {web}/two.txt | (cd {api} && cat one.txt)"),
                false,
            ),
            (
                format!("cat {web}/two.txt |& (cd {api} && cat one.txt)"),
                false,
            ),
            (format!("(cd {api} && cat one.txt) |& cat"), true),
            (format!("(cd {api} && cat .env) |& cat"), false),
            (
                format!("(cd {api} && cat one.txt) & cat {web}/two.txt"),
                false,
            ),
            // A nesting, a redirect or an expansion beside a bracket is text
            // this pass has not read.
            (
                format!("((cd {api} && cat one.txt)) && cat {web}/two.txt"),
                false,
            ),
            (
                format!("(cd {api} && cat one.txt) > out.txt && cat {web}/two.txt"),
                false,
            ),
            (
                format!("(cd {api} && cat $(echo one.txt)) && cat {web}/two.txt"),
                false,
            ),
        ] {
            assert_eq!(
                evaluate(harness, &command, &root) == "allow",
                allowed,
                "{harness}: {command}"
            );
        }
    }
    std::fs::remove_dir_all(root).unwrap();
}

/// A list whose elements are brace groups: `{ cd api && npm test; } && echo ok`
/// and the `cmd || { echo failed; exit 1; }` fallback a test script writes.
/// A brace group runs its list in the current shell, so the list it holds is
/// what the text after the group already builds on. Only a subshell list was
/// read that way, so these spellings stayed at the compound-shell refusal and
/// asked, whatever the lists were.
#[test]
fn a_list_of_brace_groups_is_read_as_the_lists_inside_them() {
    let nonce = crate::unique_nanos::unique_nanos();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/command-group-fixtures")
        .join(format!("fixture-{}-{nonce}", std::process::id()));
    std::fs::create_dir_all(root.join("api")).unwrap();
    std::fs::create_dir_all(root.join("web")).unwrap();
    let root = std::fs::canonicalize(root).unwrap();
    let api = root.join("api");
    let web = root.join("web");
    std::fs::write(api.join("one.txt"), "ordinary fixture\n").unwrap();
    std::fs::write(api.join(".env"), "SYNTHETIC_ONLY=fixture\n").unwrap();
    std::fs::write(web.join("two.txt"), "ordinary fixture\n").unwrap();
    let api = api.display().to_string();
    let web = web.display().to_string();

    for harness in ["omp", "zcode", "claude-code", "codex", "cursor"] {
        for (command, allowed) in [
            // Every element is the list its brackets hold.
            (
                format!("{{ cd {api} && cat one.txt; }} && cat {web}/two.txt"),
                true,
            ),
            (
                format!("{{ cd {api} && cat one.txt; }} && {{ cd {web} && cat two.txt; }}"),
                true,
            ),
            (
                format!("{{ cd {api} && cat one.txt; }}; {{ cd {web} && cat two.txt; }}"),
                true,
            ),
            (
                format!("cat {web}/two.txt && {{ cd {api} && cat one.txt; }}"),
                true,
            ),
            (
                format!("cat {api}/one.txt || {{ cat {web}/two.txt; }}"),
                true,
            ),
            // A brace group leaves its directory change behind it, so the
            // text after the group is read in the directory the group
            // reached, not the one the command started in.
            (
                format!("{{ cd {web} && cat two.txt; }} && cat two.txt"),
                true,
            ),
            (
                format!("{{ cd {web} && cat two.txt; }} && cat one.txt"),
                false,
            ),
            // What one list is refused for, the command is refused for.
            (
                format!("{{ cd {api} && cat .env; }} && cat {web}/two.txt"),
                false,
            ),
            (
                format!("{{ cd {api} && cat one.txt; }} && {{ cd {api} && rm one.txt; }}"),
                false,
            ),
            (
                format!("{{ cd {api} && cat $(echo one.txt); }} && cat {web}/two.txt"),
                false,
            ),
            // A text filter after the group only reshapes what the list
            // prints, so the list decides it. A stage that runs what it reads,
            // or a `&` child, is something the blanked text no longer has.
            (format!("{{ cd {api} && cat one.txt; }} | cat"), true),
            (format!("{{ cd {api} && cat one.txt; }} | sh"), false),
            (
                format!("{{ cd {api} && cat one.txt; }} & cat {web}/two.txt"),
                false,
            ),
            // `{` is a word unless whitespace separates it from the list, and
            // the list has to be terminated for `}` to be a bracket.
            (
                format!("{{cd {api} && cat one.txt; }} && cat {web}/two.txt"),
                false,
            ),
            (
                format!("{{ cd {api} && cat one.txt }} && cat {web}/two.txt"),
                false,
            ),
            // A bracket of its own, a redirect or an expansion inside the
            // group is text this pass has not read.
            (
                format!("{{ (cd {api} && cat one.txt); }} && cat {web}/two.txt"),
                false,
            ),
            (
                format!("{{ cd {api} && cat one.txt > out.txt; }} && cat {web}/two.txt"),
                false,
            ),
        ] {
            assert_eq!(
                evaluate(harness, &command, &root) == "allow",
                allowed,
                "{harness}: {command}"
            );
        }
    }
    std::fs::remove_dir_all(root).unwrap();
}

/// A brace group runs its list in the shell that reached it, so a `cd` inside
/// one outlives the group — but only when the shell actually ran the list.
/// Reading the operators of the group's own shell must not hide the operator
/// that decides whether the group runs at all: `false && { cd elsewhere; }`
/// leaves the shell where it was, and a pipeline or a background job runs the
/// list in a child whose directory never comes back. A command after such a
/// group has no proven directory, so it is not read as though it had one.
#[test]
fn a_brace_group_the_shell_may_not_have_run_carries_no_directory_out_of_it() {
    let nonce = crate::unique_nanos::unique_nanos();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/command-group-fixtures")
        .join(format!("conditional-{}-{nonce}", std::process::id()));
    std::fs::create_dir_all(root.join("project")).unwrap();
    let root = std::fs::canonicalize(root).unwrap();
    let project = root.join("project");
    std::fs::write(project.join("one.txt"), "ordinary fixture\n").unwrap();
    // The same name beside the group leads to the secret file, so a read the
    // shell runs there must not be answered for the one inside it.
    std::fs::write(root.join(".env"), "SYNTHETIC_ONLY=fixture\n").unwrap();
    std::os::unix::fs::symlink(root.join(".env"), root.join("one.txt")).unwrap();
    let inside = project.display().to_string();

    for harness in ["omp", "zcode", "claude-code", "codex", "cursor"] {
        for (command, allowed) in [
            // The shell reaches the group whatever the list returns, so the
            // directory it leaves behind is the one the next command runs in.
            (format!("{{ cd {inside}; }} && cat one.txt"), true),
            (format!("{{ cd {inside}; }}; cat one.txt"), true),
            // An operator before the group decides whether the list runs, so
            // the directory after it is not one Guard can read.
            (
                format!("test -d x && {{ cd {inside}; }}; cat one.txt"),
                false,
            ),
            (format!("false && {{ cd {inside}; }}; cat one.txt"), false),
            (format!("false || {{ cd {inside}; }}; cat one.txt"), false),
            // `&&` on both sides skips the read together with the group.
            (format!("false && {{ cd {inside}; }} && cat one.txt"), true),
            // `||` after the group runs what follows only when the group
            // failed, so the directory the list opened is not the one the
            // next command stands in.
            (format!("{{ cd {inside}; }} || cat one.txt"), false),
            // A pipeline or a background job runs the list in a child shell,
            // which leaves the directory exactly as `(` does.
            (format!("{{ cd {inside}; }} | cat; cat one.txt"), false),
            (
                format!("cat one.txt | {{ cd {inside}; }}; cat one.txt"),
                false,
            ),
        ] {
            assert_eq!(
                evaluate(harness, &command, &root) == "allow",
                allowed,
                "{harness}: {command}"
            );
        }
    }
    std::fs::remove_dir_all(root).unwrap();
}

/// A descriptor sink inside a group opens no file: `2>/dev/null` and `2>&1`
/// stay on the command they follow once the brackets are blanked. Agents
/// write `ls && (cat package.json 2>/dev/null || true) && (find . | head)` to
/// look around a project, and any `>` in a group sent the whole list to the
/// compound-shell refusal unless the group happened to end the command.
#[test]
fn a_descriptor_sink_inside_a_group_reads_as_written() {
    let nonce = crate::unique_nanos::unique_nanos();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/command-group-fixtures")
        .join(format!("sinks-{}-{nonce}", std::process::id()));
    std::fs::create_dir_all(root.join("project")).unwrap();
    let root = std::fs::canonicalize(root).unwrap();
    let project = root.join("project");
    std::fs::write(project.join("package.json"), "{}\n").unwrap();
    std::fs::write(project.join(".env"), "SYNTHETIC_ONLY=fixture\n").unwrap();

    for harness in ["omp", "claude-code", "codex"] {
        for (command, allowed) in [
            (
                "ls -la && (cat package.json 2>/dev/null || true) && (find . -maxdepth 2 -type f | sort | head -80)",
                true,
            ),
            ("(cat package.json 2>/dev/null || true) && ls -la", true),
            ("(cat package.json 2>&1) && (ls)", true),
            ("(cat package.json >/dev/null) && ls", true),
            ("(cat package.json 2>>/dev/null) && ls", true),
            ("{ cat package.json 2>/dev/null; } && ls", true),
            // Only the null device and descriptor copies are sinks.
            ("(cat package.json 2>/dev/nullx) && ls", false),
            // A closing brace is not a metacharacter, so `>&1}` names the
            // file `1}` and writes it.
            ("(cat package.json >&1}) && ls", false),
            ("{ cat package.json >&1} ; } && ls", false),
            // `>& out` is the older spelling of `&> out`, judged as that write.
            ("(cat package.json >& out) && ls", true),
            ("(cat package.json >& ~/out) && ls", false),
            // An empty standard input opens no file either.
            ("(cat package.json 2>/dev/null </dev/null) && ls", true),
            // A sink after the group opens no file either. The blanked text
            // hands it to the last command only, which changes where output
            // goes and nothing the list inside can run.
            ("(cat package.json) 2>/dev/null && ls", true),
            ("ls -la && (cat package.json 2>/dev/null; ls) 2>&1", true),
            ("(cat package.json; ls) 2>&1 && ls", true),
            ("(cat package.json) >/dev/null 2>&1; ls", true),
            ("{ cat package.json; ls; } 2>&1 && ls", true),
            // A file sink or a background job after the group, or a
            // sink the shell reads as a file name, keeps the refusal. The
            // file sinks write outside the workspace: a write inside it is
            // allowed on its own merits.
            ("(cat package.json) > ~/out.txt && ls", false),
            ("(cat package.json) 2>&1 > ~/out.txt && ls", false),
            ("(cat package.json) 2>/dev/nullx && ls", false),
            ("(cat package.json) >&1} && ls", false),
            ("(cat package.json) 2>&1 | cat", true),
            ("(cat .env) 2>&1 | cat", false),
            ("(cat package.json) 2>&1 & ls", false),
            ("(cat package.json) </dev/null && ls", true),
            // The list inside still decides.
            ("(cat .env </dev/null) && ls", false),
            ("(cat .env 2>/dev/null) && ls", false),
            ("(cat .env) 2>&1 && ls", false),
            ("(cat package.json 2>/dev/null; rm package.json) && ls", false),
            ("(cat package.json; rm package.json) 2>&1 && ls", false),
        ] {
            assert_eq!(
                evaluate(harness, command, &project) == "allow",
                allowed,
                "{harness}: {command}"
            );
        }
    }
    std::fs::remove_dir_all(root).unwrap();
}

/// `cd web && { echo a; cat one.txt; }` runs its list only after the `cd`
/// succeeded, so every command in it stands in `web`. The group was kept whole
/// because the flattened text runs `cat` even when `cd` fails, and the whole
/// group then reached the workspace sandbox while `cd web && echo a && cat
/// one.txt` was allowed. The decision now reads the list, which can only judge
/// its commands in more cases; what any of them is refused for still refuses.
#[test]
fn a_list_group_behind_a_conditional_is_read_as_the_list_inside_it() {
    let nonce = crate::unique_nanos::unique_nanos();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/command-group-fixtures")
        .join(format!("conditional-list-{}-{nonce}", std::process::id()));
    std::fs::create_dir_all(root.join("project")).unwrap();
    let root = std::fs::canonicalize(root).unwrap();
    let project = root.join("project");
    std::fs::write(project.join("one.txt"), "ordinary fixture\n").unwrap();
    std::fs::write(project.join(".env"), "SYNTHETIC_ONLY=fixture\n").unwrap();
    let inside = project.display().to_string();

    for harness in ["omp", "zcode", "claude-code", "codex", "cursor"] {
        for (command, allowed) in [
            (format!("cd {inside} && {{ echo a; cat one.txt; }}"), true),
            (format!("cd {inside} && {{ echo a && cat one.txt; }}"), true),
            (
                format!("cat {inside}/one.txt || {{ echo a; ls {inside}; }}"),
                true,
            ),
            // The list's own commands are still judged on their merits.
            (format!("cd {inside} && {{ echo a; cat .env; }}"), false),
            (format!("cd {inside} && {{ echo a; rm one.txt; }}"), false),
            ("cd /etc && { echo a; cat passwd; }".to_owned(), false),
            (format!("cd {inside} && {{ cd /etc; cat passwd; }}"), false),
            // A list group that feeds or precedes more text keeps its group.
            (
                format!("cd {inside} && {{ echo a; cat one.txt; }} | sh"),
                false,
            ),
        ] {
            assert_eq!(
                evaluate(harness, &command, &root) == "allow",
                allowed,
                "{harness}: {command}"
            );
        }
    }
    std::fs::remove_dir_all(root).unwrap();
}
