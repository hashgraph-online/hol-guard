use super::{
    command_reads_environment_secrets, command_reads_environment_secrets_with_caller_cwd,
    printer_expands_secret, without_named_environment_uses, without_node_port_reads,
};
use serde_json::Value;

struct Cleanup(std::path::PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

fn link_file(target: &std::path::Path, link: &std::path::Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(target, link).unwrap();
}

#[test]
fn old_python_vectors_match_native_classification() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/environment_secret_dump/parity_vectors.json"
    ))
    .unwrap();
    let temporary =
        std::env::temp_dir().join(format!("environment-secret-parity-{}", std::process::id()));
    let root = temporary.join("workspace");
    std::fs::create_dir(&temporary).unwrap();
    let _cleanup = Cleanup(temporary.clone());
    std::fs::create_dir(&root).unwrap();
    for (name, content) in vectors["fixtures"].as_object().unwrap() {
        let target = root.join(name);
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(target, content.as_str().unwrap()).unwrap();
    }
    link_file(&root.join("reader.py"), &root.join("linked.py"));
    let outside = temporary.join("outside.py");
    std::fs::write(&outside, vectors["fixtures"]["reader.py"].as_str().unwrap()).unwrap();
    link_file(&outside, &root.join("linked-outside.py"));
    std::fs::write(root.join("invalid.py"), [0xff, 0xfe]).unwrap();
    std::fs::write(root.join("huge.py"), vec![b'#'; 256 * 1024 + 1]).unwrap();
    for case in vectors["cases"].as_array().unwrap() {
        let command = case["command"].as_str().unwrap();
        let cwd = if case.get("cwd").is_some_and(Value::is_null) {
            None
        } else {
            Some(root.as_path())
        };
        assert_eq!(
            command_reads_environment_secrets_with_caller_cwd(
                command,
                cwd,
                Some(&root),
                Some(&root)
            )
            .unwrap(),
            case["matched"].as_bool().unwrap(),
            "command={command:?}"
        );
    }
}

#[test]
fn local_script_changes_are_observed_on_each_call() {
    let root =
        std::env::temp_dir().join(format!("environment-secret-drift-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let _cleanup = Cleanup(root.clone());
    let script = root.join("reader.py");
    std::fs::write(&script, "print('hello')").unwrap();
    assert!(
        !command_reads_environment_secrets("python reader.py", Some(&root), Some(&root)).unwrap()
    );
    std::fs::write(&script, "import os; print(os.environ)").unwrap();
    assert!(
        command_reads_environment_secrets("python reader.py", Some(&root), Some(&root)).unwrap()
    );
}

#[test]
fn printing_a_credential_variable_is_a_secret_read() {
    for text in [
        "echo \"$GITHUB_TOKEN\" > p.txt",
        "printf '%s' ${NPM_TOKEN}",
        "echo Bearer $OPENAI_API_KEY",
    ] {
        assert!(printer_expands_secret(text), "{text}");
    }
    for text in ["echo \"$PATH\" > p.txt", "echo ${HOME}/x", "printf hello"] {
        assert!(!printer_expands_secret(text), "{text}");
    }
}

#[test]
fn only_dotted_port_variables_are_blanked_from_the_node_environment() {
    for (text, kept) in [
        ("listen(process.env.port||3000)", "listen( ||3000)"),
        (
            "listen(number(process.env.port ?? 3000))",
            "listen(number(  ?? 3000))",
        ),
        (
            "listen(process.env.dev_port, process.env.vite_port)",
            "listen( ,  )",
        ),
        ("listen(process.env . port)", "listen( )"),
    ] {
        assert_eq!(without_node_port_reads(text), kept, "{text}");
    }
    for text in [
        "r.end(json.stringify(process.env))",
        "listen(process.env.port);r.end(process.env.github_token)",
        "process.env['port']",
        "process.env[name]",
        "process.env.port_token",
        "process.env.passport",
        "process.env.port$x",
        "process.env.port/u005ftoken",
        "process.env.port/u0041iner_token",
        "process.env.port\\u005ftoken",
        "process.env.porté",
        "process.env?.port",
        "{...process.env}",
        "object.keys(process.env)",
    ] {
        assert!(
            without_node_port_reads(text).contains("process.env"),
            "{text}"
        );
    }
}

#[test]
fn named_non_credential_environment_uses_are_blanked() {
    for text in [
        "os.environ['pager'] = str(p.resolve())",
        "os.environ.pop('less', none)",
        "print(os.environ['pager'])",
        "os.environ.get('home')",
        "os.environ.get(/\"home/\")",
        "os.environ.setdefault('term', 'dumb')",
        "os.environb[b'lang']",
        "os.getenv('lang')",
        "process.env['node_env']",
        "process.env.node_env === 'test'",
        "subprocess.run([sys.executable, /\"-c/\", /\"print(1)/\"], env={**os.environ, /\"pythonhashseed/\": /\"0/\"})",
        "subprocess.run(cmd, env=os.environ.copy())",
        "subprocess.run(cmd, env=os.environ)",
        "import os/nos.environ['pager'] = 'x'/nos.environ.pop('less', none)",
        "/tos.getenv('lang')/rprocess.env.node_env",
    ] {
        let kept = without_named_environment_uses(text);
        assert!(
            !kept.contains("os.environ")
                && !kept.contains("os.getenv")
                && !kept.contains("process.env"),
            "{text}"
        );
    }
}

#[test]
fn child_process_environments_and_path_are_blanked() {
    for text in [
        "subprocess.run(['make'], env=os.environ)",
        "subprocess.popen(cmd, cwd='.', env={**os.environ, 'seed': '0'})",
        "os.environ['path']",
        "os.environ.get('home', '/tmp')",
        "subprocess.run(['echo', 'x'], env=os.environ)",
        "check_output(['ls'], env={**os.environ})",
        // An apostrophe in earlier prose, or the shell quotes around an
        // inline body, does not leave the call unproven.
        "guard's check: python3 -c 'import os, subprocess, sys; subprocess.run([sys.executable, \"-c\", \"print(1)\"], env={**os.environ, \"seed\": \"0\"})'",
        "it's a probe\npython3 << 'eof'\nimport os, subprocess, sys\nsubprocess.run([sys.executable, '-c', 'print(1)'], env={**os.environ, 'seed': '0'})\neof",
    ] {
        let kept = without_named_environment_uses(text);
        assert!(!kept.contains("os.environ"), "{text}: {kept}");
    }
}

#[test]
fn environment_dumps_and_credential_names_stay_in_place() {
    for text in [
        "os.environ",
        "print(os.environ)",
        "dict(os.environ.items())",
        "os.environ.copy()",
        "os.environ[name]",
        "os.environ['github_token']",
        "os.environ['openai_api_key']",
        "os.environ['pgpassword']",
        "os.environ['database_url']",
        "os.environ.get('aws_session_token')",
        "os.getenv('signing_secret')",
        "process.env['npm_auth']",
        "process.env.githubtoken",
        "process.env.port/u005ftoken",
        "process.env.porté",
        "{...process.env}",
        "os.environ['pager']; print(os.environ)",
        "print({**os.environ})",
        "print({**os.environ, 'x': 1})",
        "env={**os.environ}; print(env)",
        "/nos.environ['github_token']",
        "xos.environ['pager'] and /nos.environ",
        "print(dict(env=os.environ))",
        "print(os.environ.get('github' + '_token'))",
        "os.getenv('aws_' + suffix)",
        "console.log(process.env.valueof())",
        "os.environ['github_pat']",
        "os.environ['mongo_uri']",
        "console.log(process.env.valueof?.())",
        "console.log(process.env.valueof`x`)",
        "console.log(process.env['valueof']?.())",
        "écrire(env=os.environ)",
        "使用run(env=os.environ)",
        "console.log(process.env.valueof /*x*/ ())",
        "console.log(process.env.valueof // x\n())",
        "console.log(process.env['valueof'] /*x*/ ())",
        "console.log(process.env.valueof.call(process))",
        "subprocess.run(\"python3 -c 'import os; print(dict(env=os.environ))'\", shell=true)",
        "print(dict(\"(run(\", env=os.environ))",
        "def 使用run(env): print(env)\n使用run(env=os.environ)",
        "$run(env=os.environ)",
        // A quoted bracket leaves the call unproven, so it stays screened.
        "subprocess.run(['echo', '('], env=os.environ)",
        // A call name inside a string is no call, however its quotes pair.
        "print(dict(a, 'run(', 'b', env=os.environ))",
        "print(dict('x run(' + 'y', env=os.environ))",
        "print(dict(tag=\"run(/\"\", env=os.environ))",
    ] {
        let kept = without_named_environment_uses(text);
        assert!(
            kept.contains("os.environ")
                || kept.contains("os.getenv")
                || kept.contains("process.env"),
            "{text}"
        );
    }
}
