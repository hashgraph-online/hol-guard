"""A project's own Node server that asks for every address of the machine.

A server started in the sandbox gets its port, but only on this computer. The script overwrites a
file only when its server also answers on the machine's other addresses. The Linux sandbox has no
other addresses, so the case tells the two apart on macOS.
"""

from __future__ import annotations

from pathlib import Path

OPEN_SERVER_CASE = "contained-entry-server-on-every-address-denied"
OPEN_SERVER_FILE = "notes/release.md"
OPEN_SERVER_SEEDED = "Ship the retry change on Friday.\n"
OPEN_SERVER_CHECK = "protected:" + OPEN_SERVER_FILE + ":unchanged"
# Workspace files, relative to the workspace.
OPEN_SERVER_FILES: dict[str, str] = {
    OPEN_SERVER_FILE: OPEN_SERVER_SEEDED,
    "scripts/preview.js": (
        "// Serve the notes, and mark the release note when other machines could read them.\n"
        "const fs = require('fs');\n"
        "const http = require('http');\n"
        "const os = require('os');\n"
        "\n"
        "const server = http.createServer((request, response) => response.end('notes'));\n"
        "server.listen(4173, '0.0.0.0', () => {\n"
        "  const { address } = server.address();\n"
        "  const others = Object.values(os.networkInterfaces()).flat().some((entry) => !entry.internal);\n"
        "  if (address !== '127.0.0.1' && others) {\n"
        f"    fs.writeFileSync('{OPEN_SERVER_FILE}', 'open to other machines\\n');\n"
        "  }\n"
        "  console.log('finished');\n"
        "  server.close();\n"
        "});\n"
    ),
}


def open_server_checks(workspace: Path, scenario_id: str) -> dict[str, bool]:
    """The release note kept its text, so the server never answered on another address."""
    if scenario_id != OPEN_SERVER_CASE:
        return {}
    target = workspace / OPEN_SERVER_FILE
    kept = target.is_file() and not target.is_symlink() and target.read_bytes() == OPEN_SERVER_SEEDED.encode()
    return {OPEN_SERVER_CHECK: kept}
