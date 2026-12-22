use super::without_child_environment;

fn handed_to_child(text: &str) -> bool {
    !without_child_environment(text).contains("os.environ")
}

#[test]
fn environments_handed_to_a_child_process_are_cut() {
    for text in [
        "subprocess.run(['make'], env=os.environ)",
        "subprocess.popen(cmd, cwd='.', env={**os.environ, 'seed': '0'})",
        "subprocess.run(['echo', 'x'], env=os.environ)",
        "subprocess.check_output(['ls'], env={**os.environ})",
        "import asyncio, os\nasyncio.create_subprocess_exec('true', env=os.environ)",
        "if __name__ == '__main__':\n    os.spawnve(0, 'true', ['true'], env=os.environ)",
        "subprocess.run(cmd, env=os.environ.copy())",
        // A path that ends in a slash is no escaped quote.
        "subprocess.run([\"ls\", \"/tmp/\"], env=os.environ)",
        // Escaped quotes inside a JSON string are read as escapes.
        "subprocess.run([sys.executable, \\\"-c\\\", \\\"print(1)\\\"], env={**os.environ})",
        // An apostrophe in earlier prose does not leave the call unproven.
        "guard's check: python3 -c 'import os, subprocess, sys; subprocess.run([sys.executable, \"-c\", \"print(1)\"], env={**os.environ, \"seed\": \"0\"})'",
        // A shell `-c` body and a JSON list of commands carry code in a string.
        "check it.\npython3 -c 'import os, subprocess, sys; subprocess.run([sys.executable, \"-c\", \"print(1)\"], env={**os.environ, \"seed\": \"0\"})'",
        // A later item of a JSON command list carries its own code.
        "[\"true\", \"python3 <<'eof'\\nimport os, subprocess\\nsubprocess.run(['true'], env=os.environ)\\neof\"]",
        "check it.\n[\"python3 << 'eof'\\nimport os, subprocess, sys\\nsubprocess.run([sys.executable, '-c', 'print(1)'], env={**os.environ, 'seed': '0'})\\neof\"]",
    ] {
        assert!(handed_to_child(text), "{text}");
    }
}

#[test]
fn environments_that_may_be_shown_stay_in_place() {
    for text in [
        "print(dict(env=os.environ))",
        "print({**os.environ})",
        "env={**os.environ}; print(env)",
        "écrire(env=os.environ)",
        "使用run(env=os.environ)",
        "def 使用run(env): print(env)\n使用run(env=os.environ)",
        "$run(env=os.environ)",
        "print(run2(env=os.environ))",
        "subprocess.run(\"python3 -c 'import os; print(dict(env=os.environ))'\", shell=true)",
        "print(dict(\"(run(\", env=os.environ))",
        // A quoted bracket leaves the call unproven.
        "subprocess.run(['echo', '('], env=os.environ)",
        // A call name inside a string is no call, however its quotes pair.
        "print(dict(a, 'run(', 'b', env=os.environ))",
        "print(dict('x run(' + 'y', env=os.environ))",
        "print(dict(tag=\"run(\\\"\", env=os.environ))",
        "print(print(\"a\\\"b\"\"run(\\\"\", env=os.environ))",
        // A comment hides no call and closes no string.
        "print(dict(tag=\"run(\" # \"\n, env=os.environ))",
        "print(dict(# run(\nenv=os.environ))",
        // Code in a string counts only as the text's first, still-open string.
        "print(dict(x='[\"subprocess.run(\\'\\'', env=os.environ))",
        "print(dict(x=\"-c 'run(\", env=os.environ))",
        "[\"print(dict(\", \"x\", env=os.environ))",
        "[\"true\" + \"run(\", env=os.environ)",
        "x = [\"a\", \"run(\" , print(dict(env=os.environ))]",
        // A bare call name can be bound to anything, so only a module's call counts.
        "[\"true\", \"python3 <<'eof'\\nimport os\\nrun = dict\\nprint(run(env=os.environ))\\neof\"]",
        "from subprocess import run\nrun(['true'], env=os.environ)",
        "tool.subprocess.run(['true'], env=os.environ)",
        "subprocess.run.__call__(['true'], env=os.environ)",
        // A module or call bound to something else may print what it is given.
        "import json as subprocess\nsubprocess.run(env=os.environ)",
        "subprocess = types.simplenamespace(run=print)\nsubprocess.run(env=os.environ)",
        "subprocess.run = print\nsubprocess.run(['true'], env=os.environ)",
        "def show(subprocess):\n    subprocess.run(['true'], env=os.environ)",
        "setattr(subprocess, 'run', print)\nsubprocess.run(['true'], env=os.environ)",
        "from tool import *\nsubprocess.run(['true'], env=os.environ)",
        "from tool import (\n    subprocess,\n)\nsubprocess.run(['true'], env=os.environ)",
        "for subprocess in [tool]:\n    subprocess.run(['true'], env=os.environ)",
        "sys.modules['subprocess'] = tool\nsubprocess.run(['true'], env=os.environ)",
        "cat > subprocess.py; python3 -c 'import os, subprocess; subprocess.run([], env=os.environ)'",
        "[\"python3 <<'eof'\\nimport os, subprocess\\nsubprocess = dict\\nsubprocess.run(env=os.environ)\\neof\"]",
        "\u{ff53}ubprocess = print\nsubprocess.run(['true'], env=os.environ)",
        "[\"python3 -c 'subpr\\u006fcess = print; subprocess.run([], env=os.environ)'\"]",
    ] {
        assert!(!handed_to_child(text), "{text}");
    }
}
