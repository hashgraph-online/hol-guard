use super::written_out;

fn reads(command: &str, list: &str) {
    assert_eq!(written_out(command).as_deref(), Some(list), "{command}");
}

#[test]
fn a_plain_setting_is_written_into_the_list() {
    reads("D=src; python3 $D/a.py", "python3 src/a.py");
    reads("D=src\npython3 ${D}/a.py", "python3 src/a.py");
    reads(
        "D='src' && cd \"$D\" && python3 a.py",
        "cd \"src\" && python3 a.py",
    );
    reads("A=src; B=a.py; python3 \"$A/$B\"", "python3 \"src/a.py\"");
    reads("D=1; echo '$D' $? $Dx", "echo '$D' $? $Dx");
    reads("D=C:/w/app; cat $D/a", "cat C:/w/app/a");
    reads(
        "D=src; cd $D && python3 - <<'PY'\nprint('$X #')\nPY",
        "cd src && python3 - <<'PY'\nprint('$X #')\nPY",
    );
}

/// The written-out text would not run the words the shell runs.
#[test]
fn a_setting_whose_use_is_not_plain_is_not_read() {
    for command in [
        "python3 a.py",
        "D=src",
        "D=src python3 a.py",
        "D=src & python3 $D/a.py",
        // The sandbox hands these on with the value from outside.
        "CI=1; python3 a.py",
        "Lang=C; python3 a.py",
        "PYTHONUTF8=0; python3 a.py",
        "D=src | cat $D/a.py",
        "D=$(ls); cat $D",
        "D=$HOME/x; cat $D",
        "D=~/x; cat $D",
        "D='a b'; cat $D",
        "D='*'; cat $D",
        "D=a,b; cat {$D,c}",
        "D=3; echo {1..$D}",
        "D=2; echo $D>out",
        "D=root; cat ~$D/x",
        "D=x; $D=1",
        "D=x; ${D%y}",
        "D=x; echo ${#D}",
        "D=for; $D x in a; do ls; done",
        "D=a; D=b; cat $D",
        "D=a; ls; D=b; cat $D",
        "D=a; for D in x y; do cat $D; done",
        "D=a; read D; cat $D",
        "D=a; cat \\$D",
        "D=a; cat `echo $D`",
        "D=a; cat $(echo $D)",
        "D=a; cat x # $D",
        "D=a; cat <<EOF\n$D\nEOF",
        "D=a; python3 - <<'PY'\nprint(1)\nPY\ncat $D",
        "D=a; cat 'open",
        "D=a;; cat $D",
    ] {
        assert_eq!(written_out(command), None, "{command}");
    }
}

/// A child process would get these from the shell, or the shell reads them.
#[test]
fn a_name_that_steers_a_program_is_not_read() {
    for name in [
        "PATH",
        "Path",
        "PYTHONPATH",
        "HOME",
        "TMP",
        "Temp",
        "GIT_DIR",
        "NODE_OPTIONS",
        "IFS",
        "BASH_ENV",
        "CDPATH",
        "UserProfile",
        "API_TOKEN",
        "_",
    ] {
        assert_eq!(
            written_out(&format!("{name}=src; python3 a.py")),
            None,
            "{name}"
        );
    }
}
