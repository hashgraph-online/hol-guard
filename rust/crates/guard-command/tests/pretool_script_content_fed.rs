//! Python fed on standard input is routed on the network clients its source
//! and the local modules it imports name, as inline `python -c` source is.
use super::pretool_script_content::{Fixture, CONTAINED, REVIEW};

/// The read-only evaluation route some platforms give piped-in Python.
const READONLY_CONTAINED: &str = "native_python_eval_readonly_containment_required";

/// Python fed on standard input that imports a local library is routed on
/// the network clients the library names, as inline source is. A library
/// that imports `socket` only for `socket.gethostname()` and also looks
/// attributes up by name (`getattr`), the shape of an iteration toolkit's
/// unique-id helper, names no client, so the probe no longer waits for review.
/// A library that opens a connection with `socket` still keeps the review.
#[cfg(unix)]
#[test]
fn a_fed_probe_importing_a_hostname_only_socket_library_keeps_the_sandbox() {
    let fixture = Fixture::new();
    fixture.write("src/pkg/__init__.py", "");
    fixture.write(
        "src/pkg/ids.py",
        concat!(
            "import os\n",
            "\n",
            "class Ids:\n",
            "    def __init__(self):\n",
            "        import socket\n",
            "        self.host = socket.gethostname()\n",
            "        self.pid = os.getpid()\n",
            "\n",
            "def pick(obj, key):\n",
            "    return getattr(obj, key, None)\n",
        ),
    );
    let command = "python3 <<'EOF'\nfrom src.pkg.ids import pick\nprint(pick(1, 'real'))\nEOF";
    for harness in ["omp", "claude-code", "codex"] {
        let result = fixture.classify(harness, command);
        assert_eq!(
            result.minimum_action, "sandbox-required",
            "{harness}: {}: {}",
            result.reason_code, result.reason
        );
        assert!(
            [CONTAINED, READONLY_CONTAINED].contains(&result.reason_code.as_str()),
            "{harness}: {}",
            result.reason_code
        );
    }
    fixture.write(
        "src/pkg/ids.py",
        concat!(
            "import socket\n",
            "\n",
            "def ping(host):\n",
            "    return socket.create_connection((host, 80))\n",
            "\n",
            "def pick(obj, key):\n",
            "    return getattr(obj, key, None)\n",
        ),
    );
    let result = fixture.classify("omp", command);
    assert_eq!(result.reason_code, REVIEW, "{}", result.reason);
}
