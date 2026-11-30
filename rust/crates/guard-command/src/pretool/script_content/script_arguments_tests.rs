use super::{program_runs_its_arguments, shell_script_runs_unnamed_programs};

#[test]
fn a_script_that_keeps_its_argument_an_argument_is_read() {
    for text in [
        "#!/bin/sh\nprintf '%s\\n' \"$1\"\n",
        "#!/bin/sh\ngh pr merge \"$1\" --squash\n",
        "#!/bin/sh\ngh pr merge \"${1}\" --squash\n",
        "#!/bin/bash\nif [[ -z \"$1\" ]]; then echo missing; exit 1; fi\ngh run view \"$1\"\n",
        "#!/bin/sh\nrev=$1\nlocal_name=\"$rev\"\necho \"$local_name\"\n",
        "#!/bin/sh\ncase \"$1\" in\n  --help) echo usage ;;\n  *) gh pr view \"$1\" ;;\nesac\n",
        "#!/bin/sh\nwhile read -r line; do echo \"$line\"; done < notes.txt\n",
        "#!/bin/sh\n[ \"$1\" -eq 0 ] && echo zero\n",
        // A redirection before the program leaves a named program in place.
        "#!/bin/sh\n>out gh pr view \"$1\"\n",
        "#!/bin/sh\n2> err.log gh run view \"$1\"\n",
        "#!/bin/sh\nrg -n \"$1\" notes.txt\n",
        // A comment that mentions the argument still runs nothing.
        "#!/bin/sh\n# Pass $1 on to gh.\ngh pr view \"$1\"\n",
        // A comment's own quotes open no string.
        "#!/bin/sh\n# Don't call tools/merge.sh with $1.\ngh pr view \"$1\"\n",
        "#!/bin/sh\necho done # it's \"fine\"\n# Run ./tools/x.sh after.\ngh pr view \"$1\"\n",
    ] {
        assert!(!shell_script_runs_unnamed_programs(text), "{text}");
    }
}

#[test]
fn a_script_that_could_run_its_argument_is_not_read() {
    for text in [
        // The argument as the program, directly or through a runner.
        "\"$1\" --version\n",
        "$1 --version\n",
        "if \"$1\"; then echo ok; fi\n",
        "x=1 \"$1\"\n",
        // A descriptor close takes no target word.
        "2>&- \"$1\"\n",
        ">&- \"$1\"\n",
        "<&- \"$1\"\n",
        "2>&- \"$1\" --version\n",
        "2>&1 \"$1\"\n",
        "command \"$1\" pr merge 42\n",
        "builtin \"$1\"\n",
        "env \"$1\"\n",
        "nohup \"$1\" &\n",
        // Launchers that start the program their operand names.
        "unshare \"$1\"\n",
        "setpriv --reuid 1000 \"$1\"\n",
        "tmux new-session \"$1\"\n",
        "cargo \"$1\"\n",
        "numactl --cpunodebind=0 \"$1\"\n",
        // Builtins and expansions that evaluate a value as arithmetic.
        "unset \"a[$1]\"\n",
        "echo \"${x:$1}\"\n",
        "echo \"${x:0:$1}\"\n",
        "n=$1; echo \"${x:n}\"\n",
        "[[ -v a[$1] ]] && echo set\n",
        "[ -v \"a[$1]\" ] && echo set\n",
        "test -R \"$1\" && echo ref\n",
        ":;[ -v \"a[$1]\" ] && echo set\n",
        "true&&test -v \"a[$1]\"\n",
        "(test -v \"a[$1]\")\n",
        "[ \"-v\" \"a[$1]\" ] && echo set\n",
        // The shell drops a quote or backslash anywhere in the operator word.
        "test -\"v\" \"a[$1]\"\n",
        "[ ''-v \"a[$1]\" ] && echo set\n",
        "test -\\v \"a[$1]\"\n",
        "test $'-v' \"a[$1]\"\n",
        "[ $\"-v\" \"a[$1]\" ] && echo set\n",
        "test $'\\x2dv' \"a[$1]\"\n",
        // Interpreters named with a version, and shells missing from the list.
        "python3.11 -c \"$1\"\n",
        "pypy3.10 -c \"$1\"\n",
        "ruby3.2 -e \"$1\"\n",
        "ruby-3.2 -e \"$1\"\n",
        "perl5.36 -e \"$1\"\n",
        "tclsh \"$1\"\n",
        "rbash -c \"$1\"\n",
        "test \"-R\" \"$1\" && echo ref\n",
        // A `#` line inside a heredoc or a multi-line string still expands.
        "cat <<EOF\n# $($1)\nEOF\n",
        "cat <<EOF\n# `$1`\nEOF\n",
        "echo \"\n# $($1)\n\"\n",
        // A `#` line that closes a multi-line string runs what follows.
        "echo \"\n# \" ; . lib.sh\n",
        "echo '\n# ' ; . lib.sh\n",
        "echo \"a \\\" b\n# \" ; . lib.sh\n",
        "cat <<EOF\nx\nEOF\necho '\n# ' ; . lib.sh\n",
        "echo $'\\'\n# ' ; . lib.sh\n",
        "echo \"$1\" | xargs\n",
        "trap \"$1\" EXIT\n",
        "time \"$1\"\n",
        "timeout 5 \"$1\"\n",
        "sudo \"$1\"\n",
        "f() { \"$@\"; }\nf \"$1\"\n",
        // The argument as code.
        "sh -c \"$1\"\n",
        "bash -c \"$1\"\n",
        "python3 -c \"$1\"\n",
        "node -e \"$1\"\n",
        "awk \"$1\" notes.txt\n",
        "sed \"$1\" notes.txt\n",
        "eval \"$1\"\n",
        "exec \"$@\"\n",
        // A helper file another interpreter runs.
        "python3 helper.py \"$1\"\n",
        "node helper.js \"$1\"\n",
        "ruby helper.rb \"$1\"\n",
        ". ./env.sh\n",
        "source env.sh\n",
        // Arithmetic or a name that evaluates the value.
        "n=$1\n(( n > 0 )) && echo positive\n",
        "echo $(( $1 + 1 ))\n",
        "[[ $1 -eq 0 ]] && echo zero\n",
        "let n=$1\n",
        "declare -i n=$1\n",
        "local -n ref=$1\n",
        "echo \"${!1}\"\n",
        "echo \"${1@P}\"\n",
        "echo \"${items[$1]}\"\n",
        "items[$1]=x\n",
        "printf -v \"$1\" '%s' x\n",
        "read \"$1\" < notes.txt\n",
        "declare \"$1\"=x\n",
        // A variable that changes how a later program is found or started.
        "PATH=\"$1\" gh pr view 42\n",
        "export PATH=$1\ngh pr view 42\n",
        "PS4=$1\nset -x\n",
        "IFS=$1\n",
        "GIT_SSH_COMMAND=\"$1\" git fetch\n",
        // A pattern as the program runs whatever file it matches.
        "*.bin \"$1\"\n",
        "(echo a; *)\n",
        // A command inside an expansion's default still runs.
        "echo \"${X:-$(\"$1\")}\"\n",
        "echo \"${X:-$(command \"$1\")}\"\n",
        "echo \"${X:-`$1`}\"\n",
        // An expansion inside the program word lets a value choose it.
        "ba$1 -c id\n",
        "x=1 ba\"$1\" -c id\n",
        // A redirection may come before the program word.
        ">out \"$1\" --version\n",
        "> out \"$1\" --version\n",
        "< in \"$1\"\n",
        "2>&1 \"$1\"\n",
        "&>log \"$1\"\n",
        // An option that names a helper the tool starts itself.
        "rg --pre \"$1\" needle notes.txt\n",
        "rg --pre=\"$1\" needle notes.txt\n",
        "rg \"--pre\" \"$1\" needle notes.txt\n",
        "rg '--pre' \"$1\" needle notes.txt\n",
        "rg --\"pre\"=\"$1\" needle notes.txt\n",
        "tar \"-I\" \"$1\" -xf a.tar\n",
        "tar -I \"$1\" -xf a.tar\n",
        "tar --use-compress-program=\"$1\" -xf a.tar\n",
        "rsync -e \"$1\" a b:\n",
        "git -c core.pager=\"$1\" log\n",
        "sort --compress-program=\"$1\" notes.txt\n",
    ] {
        assert!(shell_script_runs_unnamed_programs(text), "{text}");
    }
}

#[test]
fn a_program_that_could_run_its_argument_is_not_read() {
    let read = |text: &str| program_runs_its_arguments(&[text.to_owned()]);
    for text in [
        "import sys\nprint(sys.argv)\n",
        "import json, sys\njson.dump({'id': sys.argv[1]}, sys.stdout)\n",
        "const id = process.argv[2];\nconsole.log(require('path').basename(id));\n",
        "import('node:fs').then((fs) => console.log(fs.existsSync(process.argv[2])));\n",
        "import sys\nprint('café', sys.argv[1])\n",
    ] {
        assert!(!read(text), "{text}");
    }
    for text in [
        "import sys\nexec(sys.argv[1])\n",
        "import sys\neval(sys.argv[1])\n",
        "import os, sys\nos.system(sys.argv[1])\n",
        "import subprocess, sys\nsubprocess.run(sys.argv[1:])\n",
        "import sys, importlib\nimportlib.import_module(sys.argv[1])\n",
        "import sys\n__import__(sys.argv[1])\n",
        "import sys, runpy\nrunpy.run_path(sys.argv[1])\n",
        "import os, sys\ngetattr(os, sys.argv[1])('x')\n",
        "import sys\nglobals()[sys.argv[1]]()\n",
        "import os, sys\nos.execvp(sys.argv[1], sys.argv[1:])\n",
        "import pickle, sys\npickle.loads(bytes.fromhex(sys.argv[1]))\n",
        "eval(process.argv[2]);\n",
        "new Function(process.argv[2])();\n",
        "require('child_process').execSync(process.argv[2]);\n",
        "require(process.argv[2]);\n",
        "import(process.argv[2]);\n",
        "require('vm').runInThisContext(process.argv[2]);\n",
        "globalThis[process.argv[2]]();\n",
        "import sys, timeit\ntimeit.timeit(sys.argv[1], number=1)\n",
        "import sys, cProfile\ncProfile.run(sys.argv[1])\n",
        "import sys, pdb\npdb.run(sys.argv[1])\n",
        "import sys, code\ncode.InteractiveConsole().push(sys.argv[1])\n",
        "import sys, trace\ntrace.Trace().run(sys.argv[1])\n",
        "import sys\nfrom pkgutil import resolve_name\nresolve_name(sys.argv[1])\n",
        // Python folds a fullwidth identifier to its plain spelling.
        "import sys\n\u{ff45}\u{ff58}\u{ff45}\u{ff43}(sys.argv[1])\n",
        "import sys\n\u{ff45}val(sys.argv[1])\n",
    ] {
        assert!(read(text), "{text}");
    }
}
