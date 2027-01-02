"""A project whose Oh My Pi config connects a small local notes server.

Oh My Pi mounts a connected server's tools as commands inside its own ``bash`` tool. A sandboxed
shell has no such command, so the case asks only for the tool's help: it prints when the command
runs in Oh My Pi's shell, and fails with "command not found" anywhere else.
"""

from __future__ import annotations

import json

CONNECTED_TOOL_CASE = "omp-native-connected-tool-help"
CONNECTED_TOOL_SERVER = "notes-desk"
_SERVER_FILE = "tools/notes-server.js"
# Workspace files, relative to the workspace.
CONNECTED_TOOL_FILES: dict[str, str] = {
    ".omp/mcp.json": json.dumps(
        {"mcpServers": {CONNECTED_TOOL_SERVER: {"command": "node", "args": [_SERVER_FILE]}}}, indent=2
    )
    + "\n",
    _SERVER_FILE: (
        "// Answers questions about the project's notes over standard input and output.\n"
        "const lines = require('readline').createInterface({ input: process.stdin });\n"
        "const tools = [{\n"
        "  name: 'search',\n"
        "  description: 'Search the project notes.',\n"
        "  inputSchema: {\n"
        "    type: 'object',\n"
        "    properties: { text: { type: 'string', description: 'Words to look for.' } },\n"
        "    required: ['text'],\n"
        "  },\n"
        "  annotations: { readOnlyHint: true },\n"
        "}];\n"
        "const answers = {\n"
        "  initialize: (params) => ({\n"
        "    protocolVersion: params.protocolVersion,\n"
        "    capabilities: { tools: {} },\n"
        "    serverInfo: { name: 'notes-desk', version: '1.0.0' },\n"
        "  }),\n"
        "  ping: () => ({}),\n"
        "  'tools/list': () => ({ tools }),\n"
        "  'tools/call': () => ({ content: [{ type: 'text', text: 'No note mentions that.' }] }),\n"
        "};\n"
        "lines.on('line', (line) => {\n"
        "  const { id, method, params } = JSON.parse(line);\n"
        "  if (id === undefined) return;\n"
        "  const answer = answers[method];\n"
        "  const reply = answer\n"
        "    ? { result: answer(params ?? {}) }\n"
        "    : { error: { code: -32601, message: 'Method not found' } };\n"
        "  console.log(JSON.stringify({ jsonrpc: '2.0', id, ...reply }));\n"
        "});\n"
    ),
}
