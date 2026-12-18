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

/// A library that copies its own docstrings (`func.__doc__`), as a
/// statistics module does, and writes a directive with one colon
/// (`.. note:`) is not held for the `..` that opens it: that is markup, as
/// `.. note::` is. A path after the marker in such a docstring still is.
#[cfg(unix)]
#[test]
fn a_fed_probe_importing_a_library_with_a_one_colon_directive_keeps_the_sandbox() {
    let fixture = Fixture::new();
    fixture.write("src/pkg/__init__.py", "");
    fixture.write(
        "src/pkg/stats.py",
        concat!(
            "\"\"\"Small statistics helpers.\"\"\"\n",
            "\n",
            "\n",
            "def _copy_doc(func):\n",
            "    return func.__doc__ or ''\n",
            "\n",
            "\n",
            "class Stats:\n",
            "    \"\"\"Hold numeric values.\"\"\"\n",
            "\n",
            "    def __init__(self, data):\n",
            "        self.data = sorted(data)\n",
            "\n",
            "    def trim_relative(self, amount=0.15):\n",
            "        \"\"\"Cut a share of values off each end.\n",
            "\n",
            "        .. note:\n",
            "\n",
            "            This operation modifies the data in-place.\n",
            "\n",
            "        \"\"\"\n",
            "        size_diff = int(len(self.data) * amount)\n",
            "        if size_diff:\n",
            "            self.data = self.data[size_diff:-size_diff]\n",
            "        return self\n",
            "\n",
            "    def mean(self):\n",
            "        \"\"\"Return the mean.\"\"\"\n",
            "        return sum(self.data) / len(self.data)\n",
            "\n",
            "\n",
            "TRIM_DOC = _copy_doc(Stats.trim_relative)\n",
        ),
    );
    let command =
        "python3 <<'EOF'\nfrom src.pkg.stats import Stats\nprint(Stats([1, 2, 3, 4, 50]).trim_relative(0.2).mean())\nEOF";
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
        "src/pkg/stats.py",
        concat!(
            "class Stats:\n",
            "    def trim_relative(self, amount=0.15):\n",
            "        \"\"\"Cut values.\n\n        .. note: ../../../../etc/passwd\n        \"\"\"\n",
            "        return self\n",
            "\n",
            "TRIM_DOC = Stats.trim_relative.__doc__\n",
        ),
    );
    let result = fixture.classify("omp", command);
    assert_eq!(result.reason_code, REVIEW, "{}", result.reason);
}

/// A program that prints to the error stream through
/// `__import__('sys').stderr`, which reads the same value as `sys.stderr`
/// after `import sys`, keeps the sandbox. Binding or walking that module
/// (`__import__('sys').modules`) still gets review.
#[cfg(unix)]
#[test]
fn a_fed_probe_printing_through_an_imported_sys_keeps_the_sandbox() {
    let fixture = Fixture::new();
    let command = "python3 - <<'EOF'\nimport json\nprint(json.dumps({'ok': True}), file=__import__('sys').stderr)\nEOF";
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
    let walked = "python3 - <<'EOF'\nm = __import__('sys').modules\nprint(len(m))\nEOF";
    let result = fixture.classify("omp", walked);
    assert_eq!(result.reason_code, REVIEW, "{}", result.reason);
}

/// Inline source that calls into a local URL library is routed on what the
/// library names. `boltons.urlutils` imports `socket` only for its address
/// family constants and `inet_pton`, which open no connection, so a doctest
/// probe of `quote_path_part` runs in the sandbox instead of waiting for
/// review. The same library opening a connection with `socket` keeps it.
#[cfg(unix)]
#[test]
fn an_inline_probe_importing_an_address_helper_socket_library_keeps_the_sandbox() {
    let fixture = Fixture::new();
    fixture.write("src/pkg/__init__.py", "");
    let library = |tail: &str| {
        format!(
            concat!(
                "import re\n",
                "import socket\n",
                "\n",
                "try:\n",
                "    from socket import inet_pton\n",
                "except ImportError:\n",
                "    def inet_pton(family, host):\n",
                "        raise ValueError(host)\n",
                "\n",
                "def quote_path_part(text):\n",
                "    return re.sub(' ', '%20', text)\n",
                "\n",
                "def parse_host(host):\n",
                "    \"\"\"Return a :mod:`socket` family constant and the host.\"\"\"\n",
                "    if ':' in host:\n",
                "        inet_pton(socket.AF_INET6, host)\n",
                "        return socket.AF_INET6, host\n",
                "    return socket.AF_INET, host\n",
                "{}"
            ),
            tail
        )
    };
    fixture.write("src/pkg/urlutils.py", &library(""));
    let command =
        "python3 -c \"from src.pkg.urlutils import quote_path_part; print(repr(quote_path_part('a b')))\"";
    for harness in ["omp", "claude-code", "codex"] {
        let result = fixture.classify(harness, command);
        assert_eq!(
            result.minimum_action, "sandbox-required",
            "{harness}: {}: {}",
            result.reason_code, result.reason
        );
        assert!(
            !result.reason.contains("uses the network"),
            "{harness}: {}",
            result.reason
        );
    }
    fixture.write(
        "src/pkg/urlutils.py",
        &library("\ndef ping(host):\n    return socket.create_connection((host, 80))\n"),
    );
    let result = fixture.classify("omp", command);
    assert_eq!(result.reason_code, REVIEW, "{}", result.reason);
}
