use super::without_read_code;

const BODY: &str = "x = open('data.csv')\nprint(len(x.read()))";

fn fed(launch: &str, rest: &str) -> String {
    format!("{launch} <<'EOF'{rest}\n{BODY}\nEOF")
}

#[test]
fn code_in_a_quoted_heredoc_is_read_as_the_interpreter_alone() {
    for (command, expected) in [
        (fed("python3 -", ""), "python3 --version\n"),
        (fed("python3", ""), "python3 --version\n"),
        (fed("node", ""), "node --version\n"),
        (fed("python3 -", " # it's a check"), "python3 --version\n"),
        (fed("node -", "") + "\n\n", "node --version\n\n"),
        (
            fed("python3 -I -u -", " | head -3"),
            "python3 --version | head -3\n",
        ),
        (
            fed("python3 -", " | head -3 # keep it short"),
            "python3 --version | head -3 # keep it short\n",
        ),
        (
            fed("cd docs && python3.12 -", " > out.txt"),
            "cd docs && python3.12 --version > out.txt\n",
        ),
        (
            fed("/opt/sample/bin/python -", ""),
            "/opt/sample/bin/python --version\n",
        ),
        // Plain operands stay, so their paths are judged with the rest.
        (
            fed("python3 - data.csv --limit=5", " | tail -2"),
            "python3 --version data.csv --limit=5 | tail -2\n",
        ),
        (
            fed("python3 -u -", " data.csv out/a.txt > run.log"),
            "python3 --version data.csv out/a.txt > run.log\n",
        ),
        (
            fed("cd docs; python3 -", "") + "\nls docs | head -3; echo done",
            "cd docs; python3 --version\nls docs | head -3; echo done",
        ),
    ] {
        assert_eq!(
            without_read_code(&command).as_deref(),
            Some(expected),
            "{command}"
        );
    }
}

#[test]
fn any_other_heredoc_leaves_the_command_as_it_was() {
    for command in [
        "python3 tool.py".to_owned(),
        // The shell fills in the body before the interpreter reads it.
        "python3 - <<EOF\nprint('$HOME')\nEOF".to_owned(),
        // Another program is fed, alone or beside the code.
        fed("bash", ""),
        fed("bash -s", ""),
        fed("cat", ""),
        fed("ruby", ""),
        fed("perl -", ""),
        fed("python3 -", "") + "\n" + &fed("bash", ""),
        fed("python3 - <<'A' | bash", "") + "\nA",
        // An operand, a setting or an option could change what the code does.
        fed("python3 - ../other/data.csv", ""),
        fed("python3 -", " ../other/data.csv"),
        fed("python3 - /opt/other/data.csv", ""),
        fed("python3 - ~/data.csv", ""),
        fed("python3 - --out=/opt/other/a.txt", ""),
        fed("python3 - -o/opt/other/a.txt", ""),
        fed("python3 - docs/../../other", ""),
        fed("python3 - .env", ""),
        fed("python3 - docs/.settings/a", ""),
        fed("python3 - \"$1\"", ""),
        fed("python3 - *.csv", ""),
        fed("python3 - 'data.csv'", ""),
        fed("python3 - a.csv", " b.csv"),
        // Without the `-`, the first operand names the program.
        fed("python3", " data.csv"),
        fed("node - data.csv", ""),
        // A quote in a comment there could be one that is left open.
        fed("python3 -", " | head -3 # it's short"),
        fed("python3 tool.py", ""),
        fed("python3 -m tool", ""),
        fed("python3 -c 'print(1)'", ""),
        fed("python3 -W error -", ""),
        fed("PYTHONPATH=/opt/other python3 -", ""),
        fed("node --require ./hook.js -", ""),
        fed("env python3 -", ""),
        // A name the shell builds, and code inside a substitution.
        fed("$PYTHON -", ""),
        fed("\"python3\" -", ""),
        // A program of the project, whatever it is named.
        fed("./python3 -", ""),
        fed("tools/python3 -", ""),
        fed("../bin/node -", ""),
        format!("echo \"$(python3 - <<'EOF'\n{BODY}\nEOF\n)\""),
        // A quote that stays open, or an escaped one, on the line of the code.
        fed("python3 -", " | grep 'a # b"),
        fed("python3 -", " | grep \\' '"),
        // Input from elsewhere stands beside the heredoc.
        fed("python3 - < data.csv", ""),
        "python3 - <<< 'print(1)'".to_owned(),
        // What runs before the code could write a module it imports.
        fed("ls; python3 -", ""),
        fed("sed -n '1p;w helper.py' README.md; python3 -", ""),
        fed("rg --hostname-bin=./helper TODO .; python3 -", ""),
        fed("cd docs > json.py; python3 -", ""),
        fed("root=$PWD\npython3 -", ""),
        fed("cd - && python3 -", ""),
        fed("for f in a b; do python3 -", "") + "\ndone",
        // What runs after it starts something.
        fed("python3 -", "") + "\nbash run.sh",
        fed("python3 -", "") + "\nmake",
        fed("python3 -", "") + "\necho \"$(bash run.sh)\"",
        fed("python3 -", "") + "\nX=1 ls",
        fed("python3 -", "") + "\n> notes.txt",
        fed("python3 -", "") + "\n\n(ls)",
        fed("python3 -", " | bash"),
        fed("python3 -", "") + "\n" + &fed("node -", ""),
        // A quote left open on the line.
        fed("python3 -", "; echo 'a"),
        String::new(),
    ] {
        assert_eq!(without_read_code(&command), None, "{command}");
    }
}
