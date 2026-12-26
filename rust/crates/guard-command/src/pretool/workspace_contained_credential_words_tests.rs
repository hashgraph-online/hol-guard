//! A Python program that only mentions a protected word runs in the workspace
//! sandbox although the workspace holds a protected file; a program that
//! could open that file, or hand its name on, keeps the review.
use crate::pretool::workspace_contained_tests::{controls, host, workspace, CONTAINED};
use std::path::{Path, PathBuf};

pub(super) struct Project(pub(super) PathBuf);

impl Drop for Project {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A project with one source file, a protected `config/secret.txt`, a plain
/// link to it and a second name for it.
pub(super) fn project(name: &str) -> Project {
    let root = workspace(name, true);
    for folder in ["src", "config", "docs"] {
        std::fs::create_dir_all(root.join(folder)).unwrap();
    }
    std::fs::write(root.join("src/login.py"), "token = 'x'\n").unwrap();
    std::fs::write(root.join("config/secret.txt"), "synthetic\n").unwrap();
    std::os::unix::fs::symlink("../config/secret.txt", root.join("docs/linked.txt")).unwrap();
    std::fs::hard_link(root.join("config/secret.txt"), root.join("docs/second.txt")).unwrap();
    std::os::unix::fs::symlink("config", root.join("settings")).unwrap();
    std::os::unix::fs::symlink("nowhere", root.join("docs/dangling.txt")).unwrap();
    Project(root)
}

fn outcome(root: &Path, command: &str) -> (String, String) {
    let home = root.parent().unwrap().to_str().unwrap().to_owned();
    let result = crate::pretool::evaluate_pre_tool_envelope_with_context(
        "claude-code",
        "PreToolUse",
        &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
        Some(&controls()),
        None,
        Some(&home),
        root.to_str(),
    );
    (result.reason_code, result.minimum_action)
}

pub(super) fn fed(program: &str) -> String {
    format!("python3 - <<'EOF'\n{program}\nEOF")
}

fn runs_contained(root: &Path, command: &str) {
    let (reason, action) = outcome(root, command);
    if !host() {
        eprintln!("skipping sandbox assertions: no workspace sandbox on this host");
        return;
    }
    assert_eq!(
        (reason.as_str(), action.as_str()),
        (CONTAINED, "sandbox-required"),
        "{command}"
    );
}

/// Neither allowed nor sent to the sandbox: a person decides.
fn asks(root: &Path, command: &str) {
    let (reason, action) = outcome(root, command);
    assert_ne!(reason, CONTAINED, "{command}");
    assert!(
        !matches!(action.as_str(), "allow" | "sandbox-required"),
        "{command}: {reason} {action}"
    );
}

#[test]
fn a_program_that_only_mentions_a_word_runs_beside_a_protected_file() {
    let project = project("credential-words-quiet");
    for command in [
        fed("p = 'src/login.py'\ns = open(p).read()\ns = s.replace('api_token', 'access_token')\nopen(p, 'w').write(s)"),
        fed("from pathlib import Path\np = Path('src/login.py')\nt = p.read_text()\nprint(t.count('client_secret'))"),
        fed("import json\nprint(json.dumps({'password': 'synthetic', 'token': 1}))"),
        fed("print('new file for the auth token')\nopen('src/new_page.py', 'w').write('x')"),
        "python3 -c \"print('password: secret'.title())\"".to_owned(),
        "python3 -c \"s = open('src/login.py').read(); print('client_secret' in s)\"".to_owned(),
        format!("{} | head -5", "python3 -c \"print('auth_token secret password')\""),
        format!("cd ./src && {}", fed("print(open('login.py').read().count('client_secret password'))")),
        "printf '%s %s 100%%' one two && python3 -c \"print('secret')\"".to_owned(),
        "test -f src/login.py && python3 -c \"print('secret')\"".to_owned(),
        "test ! -s docs/none.txt && python3 -c \"print('secret')\"".to_owned(),
    ] {
        runs_contained(&project.0, &command);
    }
}

#[test]
fn a_program_that_could_open_a_protected_file_asks() {
    let project = project("credential-words-paths");
    std::fs::write(project.0.join(".env"), "MARKER=synthetic\n").unwrap();
    std::os::unix::fs::symlink(".env", project.0.join("ordinary.txt")).unwrap();
    let with_path = "from pathlib import Path\n";
    for program in [
        "print(open('config/secret.txt').read())".to_owned(),
        "print(open('./config/secret.txt').read())".to_owned(),
        "print(open('src/../config/secret.txt').read())".to_owned(),
        "print(open('settings/secret.txt').read())".to_owned(),
        "print(open('docs/linked.txt').read(), 'secret')".to_owned(),
        "print(open('docs/second.txt').read(), 'secret')".to_owned(),
        "print(open('docs/dangling.txt').read(), 'secret')".to_owned(),
        "print(open('/etc/hosts').read(), 'secret')".to_owned(),
        "print(open('../notes.txt').read(), 'secret')".to_owned(),
        "a = 'sec' + 'ret'\nprint(open('config/' + a + '.txt').read(), 'secret')".to_owned(),
        "a = 'secret'\nprint(open(f'config/{a}.txt').read())".to_owned(),
        "print(open('config/' + 'terces'[::-1] + '.txt').read(), 'secret')".to_owned(),
        "a = 'secret'\nprint(open('/'.join(['config', a + '.txt'])).read())".to_owned(),
        format!("{with_path}for f in Path('config').iterdir(): print('secret', f.read_text())"),
        format!("{with_path}for f in Path('.').rglob('*.txt'): print('secret', f.read_text())"),
        format!("{with_path}Path('config').rename('plain')\nprint('secret')"),
        format!("{with_path}Path('docs/a').symlink_to('config')\nprint('secret')"),
        format!("{with_path}p = Path('config') / 'secret.txt'\nprint(p.read_text())"),
        "def f():\n    '../secret.txt'\nprint(open(f.__code__.co_consts[0]).read())".to_owned(),
        format!("{with_path}print('client secret', Path('ordinary.txt').read_text())"),
        "import os; print(os.environ['AWS_SECRET_ACCESS_KEY'])".to_owned(),
        "open('json.py', 'w').write('secret')".to_owned(),
        "open('json/__init__.py', 'w').write('secret')".to_owned(),
        "import subprocess\nsubprocess.run(['cat', 'secret'])".to_owned(),
    ] {
        asks(&project.0, &fed(&program));
    }
}

#[test]
fn a_name_handed_to_another_step_asks() {
    let project = project("credential-words-steps");
    let named = "python3 -c \"print('config/' + 'terces'[::-1] + '.txt', end='')\"";
    let word = "python3 -c \"print('secret')\"";
    for command in [
        format!("{named} | xargs cat"),
        format!("{named} | cat $(cat)"),
        format!("cat $({named})"),
        format!("{word} | sort --files0-from=-"),
        format!("{word} | wc --files0-from=-"),
        format!("{word} | wc --files0=-"),
        format!("{word} | sort -R --random-source=config/secret.txt"),
        format!("{word} | sort -R --random-source config/secret.txt"),
        format!("{word} | tail --unknown=config/secret.txt"),
        // These set a variable of the shell, so the next word would name
        // another program.
        format!("printf -v PATH src && {word}"),
        format!("printf '%s%n' 1 PATH && {word}"),
        format!("printf '%s%5n' 1 PATH && {word}"),
        format!("printf -- '%n' PATH && {word}"),
        format!("printf '%d' PATH=1 && {word}"),
        format!("printf '%*s' PATH=1 a && {word}"),
        format!("printf '%.*s' PATH=1 a && {word}"),
        format!("printf '%' && {word}"),
        format!("test -t PATH=1; {word}"),
        format!("test ! -t PATH=1 && {word}"),
        format!("test 1 -eq PATH=1; {word}"),
        format!("test -v PATH=1; {word}"),
        format!("{word} | grep -f - docs/a.txt"),
        format!("{word} | grep -r x ."),
        format!("{word} | sh"),
        format!("{word} | python3"),
        format!("{word} | python3 -"),
        format!("{word} && python3 src/login.py"),
        format!("{word} && ln config/secret.txt docs/third.txt"),
        format!("{word} && cat config/secret.txt"),
        format!("{word} && cat docs/linked.txt"),
        format!("{word} && cat docs/second.txt"),
        format!("{word} && cat config/*"),
        format!("{word} && env"),
        format!("{word} > docs/names.txt"),
        "python3 src/login.py <<'EOF'\nprint('secret')\nEOF".to_owned(),
        "python3 -m json.tool <<'EOF'\nprint('secret')\nEOF".to_owned(),
        "sh <<'EOF'\ncat config/secret.txt\nEOF".to_owned(),
        // The shell expands what an unquoted delimiter opens.
        "python3 - <<EOF\nprint('secret', open('$HOME').read())\nEOF".to_owned(),
        // Every program must be proven, not only the one with the word.
        format!("{word} && python3 -c \"import sys; print(open(sys.argv[1]).read())\" docs/a"),
        // Moving elsewhere changes which file a path names.
        format!("cd ./config && {word} && cat secret.txt"),
        format!("cd .. && {word}"),
        format!("cd \"$HOME\" && {word}"),
        format!("PYTHONSTARTUP=src/login.py {word}"),
        format!("PYTHONPATH=src {word}"),
        "./python3 -c \"print('secret')\"".to_owned(),
        // A command that spells a marker is not one this proof reads.
        format!("{word} guard-inline-program"),
    ] {
        asks(&project.0, &command);
    }
}

#[test]
fn every_folder_a_program_may_start_in_is_checked() {
    let project = project("credential-words-folders");
    std::fs::create_dir_all(project.0.join("src/inner")).unwrap();
    // `docs/page.txt` is plain from the project and a link from `src`.
    std::fs::create_dir_all(project.0.join("src/docs")).unwrap();
    std::fs::write(project.0.join("docs/page.txt"), "plain\n").unwrap();
    std::os::unix::fs::symlink(
        "../../config/secret.txt",
        project.0.join("src/docs/page.txt"),
    )
    .unwrap();
    let program = fed("print('secret', open('docs/page.txt').read())");
    runs_contained(&project.0, &program);
    asks(&project.0, &format!("cd ./src && {program}"));
    asks(&project.0, &format!("cd ./src; {program}"));
    // `CDPATH` could send a bare word to another folder.
    let plain = fed("print('secret')");
    runs_contained(&project.0, &format!("cd ./src && {plain}"));
    asks(&project.0, &format!("cd src && {plain}"));
}

#[test]
fn a_module_beside_the_program_asks() {
    let project = project("credential-words-module");
    let command = fed("import json\nprint(json.dumps('secret'))");
    runs_contained(&project.0, &command);
    std::fs::write(project.0.join("json.py"), "x = 1\n").unwrap();
    asks(&project.0, &command);
}

/// `aliases/ordinary.txt` leads through `.env` to `config/data.txt`: neither
/// end of the chain shows the protected name between them.
#[test]
fn a_path_through_a_link_asks() {
    let project = project("credential-words-links");
    let root = &project.0;
    let link = |to: &str, at: &str| std::os::unix::fs::symlink(to, root.join(at)).unwrap();
    std::fs::create_dir_all(root.join("aliases")).unwrap();
    std::fs::write(root.join("config/data.txt"), "synthetic\n").unwrap();
    link("config/data.txt", ".env");
    link("../.env", "aliases/ordinary.txt");
    link("docs", "pages");
    std::fs::write(root.join("docs/page.txt"), "plain\n").unwrap();
    let word = fed("print('secret')");
    let absolute = |path: &str| root.join(path).to_str().unwrap().to_owned();
    for path in ["aliases/ordinary.txt", "pages/page.txt", "pages/new.txt"] {
        for spelled in [path.to_owned(), absolute(path)] {
            asks(
                root,
                &fed(&format!("print('secret', open('{spelled}').read())")),
            );
            // `cat` has nothing to read where no file is yet.
            if root.join(path).exists() {
                asks(root, &format!("cat {spelled} && {word}"));
            }
        }
    }
    asks(root, &format!("cd ./pages && {word}"));
    let opens = |spelled: &str| fed(&format!("print('secret', open('{spelled}').read())"));
    for spelled in ["docs/page.txt", "./docs/./page.txt"] {
        runs_contained(root, &opens(spelled));
    }
    // A fed program may name an absolute path only in the shared temporary
    // folder (`host_reach_paths`), which a Mac user's own one is not.
    let spelled = absolute("docs/page.txt");
    if ["/tmp/", "/private/tmp/"]
        .iter()
        .any(|shared| spelled.starts_with(shared))
    {
        runs_contained(root, &opens(&spelled));
    } else {
        asks(root, &opens(&spelled));
    }
}

/// `json` leads to an empty folder; the program makes it a package by writing
/// `plain/__init__.py`, whose own path names no module.
#[test]
fn a_link_named_like_a_module_asks() {
    let project = project("credential-words-linked-module");
    let root = &project.0;
    let command = fed(
        "open('plain/__init__.py', 'w').write('x = 1')\nimport json\nprint(json.dumps('secret'))",
    );
    std::fs::create_dir_all(root.join("plain")).unwrap();
    runs_contained(root, &command);
    std::os::unix::fs::symlink("plain", root.join("json")).unwrap();
    asks(root, &command);
    asks(root, &fed("print('secret')"));
}

#[test]
fn a_bare_word_counts_when_an_entry_has_that_name() {
    let project = project("credential-words-bare");
    let command = fed("print('secret')");
    runs_contained(&project.0, &command);
    std::fs::create_dir_all(project.0.join("secret")).unwrap();
    asks(&project.0, &command);
}
