use super::only_connects;

const FETCHES: &str = "const page = await fetch('http://127.0.0.1:3000/');\n";

fn connects(command: &str, at: usize, source: &str) -> bool {
    let model = crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.into(),
        dialect: "posix".into(),
        transport: "shell_string".into(),
        extraction_provenance: "pre-tool-generic".into(),
    })
    .unwrap();
    assert_eq!(model.confidence, "exact", "{command}");
    only_connects(&model.segments, at, &[source.to_owned()])
}

#[test]
fn a_smoke_test_beside_the_projects_checks_only_connects() {
    for (command, at) in [
        ("node smoke.js", 0),
        ("node smoke.js && npm test", 0),
        ("npm run lint && npm run test:unit && node smoke.js", 2),
        ("node smoke.js && pnpm --silent run build", 0),
        ("echo ready && node smoke.js | head -5", 1),
        ("node smoke.js && npm --workspace web test", 0),
        ("node smoke.js && npm run --workspace=web test", 0),
        ("node smoke.js && pnpm -w --filter web run build", 0),
    ] {
        assert!(connects(command, at, FETCHES), "{command}");
    }
}

/// A step that may be the server needs the port to serve on, and is judged
/// as a server.
#[test]
fn a_step_that_may_serve_is_not_a_client() {
    for (command, at) in [
        ("npm start && node smoke.js", 1),
        ("npm run dev && node smoke.js", 1),
        ("npm run test-server && node smoke.js", 1),
        ("npm exec serve && node smoke.js", 1),
        ("npm --workspace test start && node smoke.js", 1),
        ("npm run --workspace test start && node smoke.js", 1),
        ("npm run --other test start && node smoke.js", 1),
        ("npm -F start test && node smoke.js", 1),
        ("node server.js && node smoke.js", 1),
        ("python3 serve.py && node smoke.js", 1),
    ] {
        assert!(!connects(command, at, FETCHES), "{command}");
    }
    for source in [
        "await fetch('http://127.0.0.1:3000/api/listen');",
        "// The Server has to serve first.",
    ] {
        let source = format!("{FETCHES}{source}\n");
        assert!(
            connects("node smoke.js && npm test", 0, &source),
            "{source}"
        );
    }
    for source in [
        "require('http').createServer().listen(3000);",
        "new (require('net').Server)();",
        "require('child_process').execSync('node server.js');",
        "Bun.serve({ port: 3000 });",
    ] {
        let source = format!("{FETCHES}{source}\n");
        assert!(
            !connects("node smoke.js && npm test", 0, &source),
            "{source}"
        );
    }
}
