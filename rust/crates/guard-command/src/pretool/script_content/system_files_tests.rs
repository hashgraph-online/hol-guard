use super::{local_root, names_system_file, names_system_file_outside};

#[test]
fn account_kernel_and_log_files_are_system_files() {
    for code in [
        "file_name = '/etc/passwd'\nwith open(file_name) as f:\n    print(f.read())",
        "open(\"/etc/shadow\").read()",
        "open('/root/.bashrc', 'a').write('alias sudo=\"rm -rf /\"')",
        "print(open('/proc/cpuinfo').read())",
        "open('/sys/kernel/vmcoreinfo').read()",
        "open('/var/lib/pam/auth').read()",
        "open('/var/log/dpkg.log').read()",
        "open('/usr/share/base-passwd/passwd.master').read()",
        "open('/usr/usrfile.txt').read()",
        "fs.readFileSync('/etc/group', 'utf8')",
        "open('/private/etc/master.passwd').read()",
        "open('/usr/bin/../../etc/passwd').read()",
        "open('/var/tmp/../../etc/shadow').read()",
        "open('/./etc/passwd').read()",
        "open('/tmp/../etc/passwd').read()",
    ] {
        assert!(names_system_file(code), "{code}");
    }
}

#[test]
fn programs_scratch_space_and_workspace_paths_are_not_system_files() {
    for code in [
        "subprocess.run(['/usr/bin/git', 'status'])",
        "subprocess.run(['/usr/local/bin/node', '--version'])",
        "open('/var/folders/xy/T/report.json').read()",
        "open('/tmp/out.txt', 'w').write('ok')",
        "open('src/etc/config.json').read()",
        "print('/etcetera')",
        "print(1 + 1)",
        "open('/tmp/./out/../report.txt').read()",
        "import json\nprint(json.dumps({'a': 1}))",
    ] {
        assert!(!names_system_file(code), "{code}");
    }
}

#[test]
fn a_program_fed_on_a_heredoc_is_read_for_system_files() {
    let home = std::env::temp_dir();
    let home = home.to_str().unwrap();
    let context = crate::pretool::PathContext {
        home_dir: Some(home),
        cwd: Some(home),
        ..Default::default()
    };
    let named = "python3 - <<'PYEOF'\nwith open('/etc/passwd') as f:\n    print(f.read())\nPYEOF";
    assert!(super::text_names_system_file(named, context));
    let local = "python3 - <<'PYEOF'\nwith open('data.csv') as f:\n    print(f.read())\nPYEOF";
    assert!(!super::text_names_system_file(local, context));
}

#[test]
fn a_heredoc_program_behind_a_launcher_keeps_its_review() {
    let home = std::env::temp_dir();
    let home = home.to_str().unwrap();
    let context = crate::pretool::PathContext {
        home_dir: Some(home),
        cwd: Some(home),
        ..Default::default()
    };
    let parse = |command: &str| {
        crate::parse_command(&crate::CommandModelRequestV1 {
            command: command.to_owned(),
            dialect: "posix".to_owned(),
            transport: "shell_string".to_owned(),
            extraction_provenance: "guard-shell".to_owned(),
        })
        .unwrap()
    };
    let review = |command: &str| {
        let mut result = crate::pretool::evaluate_pre_tool_envelope_with_context(
            "zcode",
            "PreToolUse",
            &serde_json::json!({"tool_name": "Bash", "tool_input": {"command": "true"}}),
            None,
            None,
            None,
            None,
        );
        super::keeps_system_file_review(&mut result, &parse(command), Some(command), context)
    };
    for launcher in ["timeout 30", "timeout -k 5 30s", "nice -n 5 timeout 30"] {
        let named =
            format!("{launcher} python3 -u - <<'PYEOF'\nprint(open('/etc/passwd').read())\nPYEOF");
        assert!(review(&named), "{named}");
        let local =
            format!("{launcher} python3 -u - <<'PYEOF'\nprint(open('data.csv').read())\nPYEOF");
        assert!(!review(&local), "{local}");
    }
}

#[test]
fn template_literals_and_bare_scratch_directories_are_read_by_quote_kind() {
    assert!(names_system_file(
        "require('fs').readFileSync(`/etc/passwd`, 'utf8')"
    ));
    for code in [
        "tempfile.mkdtemp(dir='/var/tmp/')",
        "os.listdir('/usr/local/')",
        "os.listdir('/usr/bin/')",
        "fs.readdirSync(`/var/tmp`)",
    ] {
        assert!(!names_system_file(code), "{code}");
    }
}

#[test]
fn ruby_perl_and_php_inline_source_is_read_for_system_files() {
    let home = std::env::temp_dir();
    let home = home.to_str().unwrap();
    let context = crate::pretool::PathContext {
        home_dir: Some(home),
        cwd: Some(home),
        ..Default::default()
    };
    for named in [
        "ruby -e 'puts File.read(\"/etc/passwd\")'",
        "perl -e 'open(my $f, \"<\", \"/etc/shadow\"); print <$f>'",
        "php -r 'echo file_get_contents(\"/etc/passwd\");'",
    ] {
        assert!(super::text_names_system_file(named, context), "{named}");
    }
    let local = "ruby -e 'puts File.read(\"Gemfile\")'";
    assert!(!super::text_names_system_file(local, context));
}

#[test]
fn comment_markers_inside_strings_or_the_other_language_do_not_hide_a_path() {
    let home = std::env::temp_dir();
    let home = home.to_str().unwrap();
    let context = crate::pretool::PathContext {
        home_dir: Some(home),
        cwd: Some(home),
        ..Default::default()
    };
    for named in [
        "python3 -c 'label = \"note # comment\"; print(open(\"/etc/passwd\").read())'",
        "python3 -c 'n = 7 // 2; print(open(\"/etc/passwd\").read())'",
        // The `#` sits inside a triple-quoted string that opened a line above.
        "python3 -c 's = \"\"\"\n#\"\"\"; print(open(\"/etc/passwd\").read())'",
        "node -e 'const s = `\n //`; console.log(require(\"fs\").readFileSync(\"/etc/passwd\", \"utf8\"))'",
    ] {
        assert!(super::text_names_system_file(named, context), "{named}");
    }
    let commented = "python3 -c 'print(1)  # open(\"/etc/passwd\")'";
    assert!(!super::text_names_system_file(commented, context));
}

#[test]
fn a_checkout_under_root_is_not_a_system_file() {
    let local = local_root(Some("/root/src/app"), Some("/root"));
    assert_eq!(local, Some("/root/src/app"));
    for code in [
        "import sys\nsys.path.insert(0, '/root/src/app')",
        "import sys\nsys.path.insert(0, '/root/src/app/lib')",
        "print(open('/root/src/app/README.md').read())",
    ] {
        assert!(names_system_file(code), "{code}");
        assert!(!names_system_file_outside(code, local), "{code}");
    }
}

#[test]
fn paths_beside_or_above_the_checkout_stay_system_files() {
    let local = local_root(Some("/root/src/app"), Some("/root"));
    for code in [
        "open('/root/.bashrc', 'a').write('x')",
        "open('/root/src/app/../../.bashrc', 'a').write('x')",
        "open('/root/src/app-old/notes').read()",
        "open('/root/src/application/notes').read()",
        "open('/root/src').read()",
        "open('/etc/passwd').read()",
    ] {
        assert!(names_system_file_outside(code, local), "{code}");
    }
}

#[test]
fn only_a_plain_checkout_directory_is_read_as_local() {
    for (cwd, home) in [
        ("/root", Some("/root")),
        ("/root/src", Some("/root/src")),
        ("/root/src/", Some("/root")),
        ("/root/.ssh", Some("/root")),
        ("/root/src/.git", Some("/root")),
        ("/root/src/../.ssh", Some("/root")),
        ("/root/./src", Some("/root")),
        ("/etc/cron.d", Some("/root")),
        ("/proc/self", Some("/root")),
        ("/sys/kernel", Some("/root")),
        ("/private/etc/ssh", Some("/root")),
        ("relative/dir", Some("/root")),
        ("/var/log", Some("/root")),
        ("/var/lib/dpkg", Some("/root")),
        ("/var/www/app", Some("/root")),
        ("/usr/share/doc", Some("/root")),
        ("/private/var/root/src", Some("/root")),
    ] {
        assert_eq!(local_root(Some(cwd), home), None, "{cwd}");
    }
    assert_eq!(local_root(None, Some("/root")), None);
    assert_eq!(
        local_root(Some("/root/src/app"), Some("/root")),
        Some("/root/src/app")
    );
}

#[test]
fn a_system_state_directory_is_never_read_as_the_checkout() {
    let local = local_root(Some("/var/log"), Some("/root"));
    assert!(names_system_file_outside("'/var/log/dpkg.log'", local));
    assert!(names_system_file_outside(
        "'/var/lib/dpkg/status'",
        local_root(Some("/var/lib/dpkg"), Some("/root"))
    ));
}

#[cfg(unix)]
#[test]
fn a_link_in_the_checkout_keeps_the_scan() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    std::fs::create_dir(root.join("lib")).unwrap();
    std::os::unix::fs::symlink("/etc", root.join("config")).unwrap();
    let local = root.to_str().unwrap();
    assert!(!super::without_links(local, "/config/shadow"));
    assert!(!super::without_links(local, "/config"));
    assert!(super::without_links(local, "/lib/module.py"));
    assert!(super::without_links(local, "/missing/file"));
    assert!(super::real_directory(local));
    assert!(!super::real_directory(
        root.join("config").to_str().unwrap()
    ));
}

#[test]
fn a_literal_that_climbs_is_never_read_as_inside_the_checkout() {
    let local = local_root(Some("/root/src/app"), Some("/root"));
    for code in [
        "open('/root/src/app/config/../shadow').read()",
        "open('/root/src/app/lib/../x').read()",
        r"open('/root/src/app/\x2e\x2e/\x2e\x2e/.ssh/id_rsa').read()",
        r"open('/root/src/app/\056\056/x').read()",
    ] {
        assert!(names_system_file_outside(code, local), "{code}");
    }
}
