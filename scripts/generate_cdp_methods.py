"""Generate the pinned DevTools protocol method list for the browser CDP table.

Reads the two upstream protocol descriptions (``browser_protocol.json`` and
``js_protocol.json`` from the ChromeDevTools/devtools-protocol repository) at a
pinned revision and writes ``contracts/browser-drivers/cdp-methods.v1.json``:
the upstream repository, the revision, each file's SHA-256 digest and protocol
version, and the sorted list of every command as ``Domain.method``.

The verb for each method lives in Rust
(``rust/crates/guard-command/src/browser_cdp_methods.rs``). A Rust test reads
this file and fails when any listed method has no explicit row in that table,
so moving the pin forces a review of every new method.

Usage::

    python scripts/generate_cdp_methods.py --revision <commit> \
        --browser-protocol path/to/browser_protocol.json \
        --js-protocol path/to/js_protocol.json [--check]

Download both files from
``https://raw.githubusercontent.com/ChromeDevTools/devtools-protocol/<commit>/json/``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

REPOSITORY = "ChromeDevTools/devtools-protocol"
SCHEMA_VERSION = "hol-guard.browser-drivers.cdp-methods.v1"
DEFAULT_OUT = Path(__file__).resolve().parent.parent / "contracts" / "browser-drivers" / "cdp-methods.v1.json"
REVISION = re.compile(r"^[0-9a-f]{40}$")
NAME = re.compile(r"^[A-Za-z][A-Za-z0-9]*$")


def _file_entry(path: Path, upstream_path: str) -> tuple[dict[str, str], list[str]]:
    raw = path.read_bytes()
    document = json.loads(raw)
    version = document.get("version", {})
    methods: list[str] = []
    for domain in document.get("domains", []):
        domain_name = domain.get("domain", "")
        if not NAME.match(domain_name):
            raise ValueError(f"unexpected domain name in {upstream_path}: {domain_name!r}")
        for command in domain.get("commands", []):
            command_name = command.get("name", "")
            if not NAME.match(command_name):
                raise ValueError(f"unexpected command name in {upstream_path}: {domain_name}.{command_name!r}")
            methods.append(f"{domain_name}.{command_name}")
    entry = {
        "path": upstream_path,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "protocol_version": f"{version.get('major', '?')}.{version.get('minor', '?')}",
    }
    return entry, methods


def build(revision: str, browser_protocol: Path, js_protocol: Path) -> dict[str, object]:
    if not REVISION.match(revision):
        raise ValueError("--revision must be a full 40-character commit id")
    files = []
    methods: set[str] = set()
    for path, upstream_path in (
        (browser_protocol, "json/browser_protocol.json"),
        (js_protocol, "json/js_protocol.json"),
    ):
        entry, listed = _file_entry(path, upstream_path)
        files.append(entry)
        methods.update(listed)
    return {
        "schema_version": SCHEMA_VERSION,
        "upstream": {"repository": REPOSITORY, "revision": revision, "files": files},
        "methods": sorted(methods),
    }


def render(document: dict[str, object]) -> str:
    return json.dumps(document, indent=2) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--revision", required=True)
    parser.add_argument("--browser-protocol", type=Path, required=True)
    parser.add_argument("--js-protocol", type=Path, required=True)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--check", action="store_true", help="fail when the committed file differs")
    args = parser.parse_args(argv)
    text = render(build(args.revision, args.browser_protocol, args.js_protocol))
    if args.check:
        current = args.out.read_text(encoding="utf-8") if args.out.exists() else ""
        if current != text:
            print(f"{args.out} is out of date; rerun without --check", file=sys.stderr)
            return 1
        return 0
    args.out.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
